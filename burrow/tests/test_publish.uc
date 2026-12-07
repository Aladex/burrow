#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The publisher (burrow.publish): the only writer and the only loader of
// `table inet burrow`. Every publication renders the whole table from the
// committed configuration and the state of every instance, whoever asked
// for it, and loads it as one nft batch that names its own epoch.
//
//   * claims: every enabled process instance's source networks go through
//     claim admission (routing.claim_admission); admitted ones replace the
//     instance's last safe claims, refused ones leave them as they were and
//     are reported. A disabled or deleted instance's claims are released
//     only once nothing of its engine is left (no stop debt, no ownership
//     record);
//   * an engine is admitted only with an intent to run, no stop debt, no
//     backoff, a known engine uid and activated claims;
//   * a publication whose result is what is already in the kernel loads
//     nothing; one that fails to load falls back to the minimal batch;
//   * with no process instance at all, no mode does anything to nft;
//   * boot renders from the configuration, never from a persisted file.
//
// nft is a fake that keeps "the kernel's" table, so every batch the
// publisher loads is recorded. The kernel's view of devices comes from a
// fake `ip` (claim admission walks device stacks), so the test runs in a
// child process with it first on PATH. Run via tests/run.sh; the real
// kernel is tests/netns/run.sh.

'use strict';

import { writefile, readfile, mkdir, popen, chmod, unlink, stat, lstat } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');
const BIN = RUN + '/publish-bin';

if (getenv('PVT_PUBLISH_CHILD') != '1') {
	mkdir(BIN);
	writefile(BIN + '/ip', '#!/bin/sh\n' +
		'd="' + BIN + '"\n' +
		'case "$*" in\n' +
		'  "-d -j link show dev "*) f="$d/link-${6}.json" ;;\n' +
		'  "-j link show master "*) f="$d/members-${5}.json"; [ -f "$f" ] || { echo "[]"; exit 0; } ;;\n' +
		'  "-j -4 route get "*|"-j -6 route get "*) echo "$*" >> "$d/route-get.log"; fam=${2#-}; shift 5; k=self; ' +
		'[ "$1" = from ] && [ "$3" = iif ] && k="$4-$2"; f="$d/route$fam-$k.json" ;;\n' +
		'  *) exit 1 ;;\n' +
		'esac\n' +
		'[ -f "$f" ] && cat "$f" || exit 1\n');
	chmod(BIN + '/ip', 0o755);
	// A strict umask: what the publisher creates must have its modes
	// whatever the umask leaves.
	let p = popen('umask 077; PVT_PUBLISH_CHILD=1 BURROW_TUNNEL_DIR=' + RUN + '/burrow-tunnel BURROW_TEST_ROOT=' + RUN +
		'/publish-root BURROW_PROC_ROOT=' + RUN + '/publish-proc PATH=' + BIN + ':' + getenv('PATH') + ' ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') +
		' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

import { cursor } from 'uci';
const PUB = require('burrow.publish');
const G = require('burrow.guards');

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
// Whether `dev` is in the guarded set of table text `t`.
function guarded(t, d) {
	let at = (t != null) ? index(t, 'set protected_devs {') : -1;
	if (at < 0)
		return false;
	let rest = substr(t, at);
	let end = index(rest, '\n\t}');
	return index((end >= 0) ? substr(rest, 0, end) : rest, '"' + d + '"') >= 0;
}
// Commits instance `n`'s claims as the activation does: its epoch recorded.
function commit(n) {
	let ps = json(readfile(getenv('BURROW_TUNNEL_DIR') + '/pubstate.json'));
	ps.instances[n].activated_epoch = ps.epoch;
	writefile(getenv('BURROW_TUNNEL_DIR') + '/pubstate.json', sprintf('%J', ps));
}
function has(t, p) {
	return type(t) == 'string' && index(t, p) >= 0;
}

function dev(name, o) {
	writefile(BIN + '/link-' + name + '.json', sprintf('%J', [ { ifname: name, ...(o || {}) } ]));
}
function ports(name, list) {
	writefile(BIN + '/members-' + name + '.json', sprintf('%J', map(list, (p) => ({ ifname: p }))));
}
dev('eth0');
for (let p in [ 'lan1', 'lan2', 'lan3', 'lan4' ])
	dev(p, { link: 'eth0', linkinfo: { info_kind: 'dsa' } });
for (let b in [ 'br-guest', 'br-kids', 'br-iot' ])
	dev(b, { linkinfo: { info_kind: 'bridge' } });
ports('br-guest', [ 'lan1' ]);
ports('br-kids', [ 'lan2' ]);
ports('br-iot', [ 'lan3' ]);
dev('eth1');

// The engine user, in a relocated /etc/passwd.
const ROOT = RUN + '/publish-root';
mkdir(ROOT);
mkdir(ROOT + '/etc');
const ME = int(trim(popen('id -u').read('all')));
const MYGID = int(trim(popen('id -g').read('all')));
const PASSWD = 'root:x:0:0:root:/root:/bin/ash\n' + sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID);
writefile(ROOT + '/etc/passwd', PASSWD);
writefile(ROOT + '/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));

// The engine runtime as root would run it, scaled to the test's user: the
// test's uid owns what is created, chown only records.
const E = require('burrow.engine');
E.io.root_uid = ME;
E.io.chown = (path, uid, gid) => true;

// ── a fake procd and a fake /proc ────────────────────────────────────────
// `service set` starts a process for each new instance of the engines
// service (in the fake /proc, as the engine user unless `as_uid` says
// otherwise) and ends the processes of instances it no longer has; `list`
// shows them. `kill` ends a process; a clock moves with each sleep.
const PROC = RUN + '/publish-proc';
mkdir(PROC);
mkdir(PROC + '/sys');
mkdir(PROC + '/sys/kernel');
mkdir(PROC + '/sys/kernel/random');
writefile(PROC + '/sys/kernel/random/boot_id', 'b0071d00-0000-4000-8000-0000000000aa\n');
let procd = {}, next_pid = 3000, as_uid = 427, svc_calls = [], procd_down = false, set_fails = false, clock_ms = 0;
// procd's fork before its exec: with `pre_exec` ({ after, uid, cmd }) a
// started process first shows procd's own command line and root's uids, as
// procd's child does until it execs, and becomes `cmd` (the instance's
// command when absent) as `uid` (as_uid when absent) once `after` sleeps
// have passed; `after` null: it never execs.
let pre_exec = null, pending_exec = [];
function proc_write(pid, cmd, uid) {
	let d = PROC + '/' + pid;
	popen('rm -rf ' + d).close();
	mkdir(d);
	writefile(d + '/cmdline', join('\u0000', cmd) + '\u0000');
	writefile(d + '/stat', sprintf('%d (engine) S 1 %d %d 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n', pid, pid, pid, pid * 7));
	writefile(d + '/status', sprintf('Name:\tengine\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%d \n' +
		'CapEff:\t0000000000000000\nCapPrm:\t0000000000000000\n', uid, uid, uid, uid, MYGID, MYGID, MYGID, MYGID, MYGID));
}
function proc_gone(pid) {
	popen('rm -rf ' + PROC + '/' + pid).close();
}
// procd itself is pid 1, the parent each started process names.
proc_write(1, [ '/sbin/procd' ], 0);
function procd_reset() {
	for (let k, v in procd)
		proc_gone(v.pid);
	procd = {};
	svc_calls = [];
	as_uid = 427;
	procd_down = false;
	set_fails = false;
	pre_exec = null;
	pending_exec = [];
}

// An intent to run with its configuration written, as the reconcile leaves
// it: the generation, the command line, the environment and the hash.
const D = require('burrow.engine.trusttunnel');
function ready_intent(iface, extra, text) {
	text = text || ('the configuration of ' + iface + '\n');
	let g = E.sha256(iface + ':' + text);
	let w = E.write_config(iface, g, text);
	return { run: true, gen: g, config_sha: E.sha256(text), argv: [ D.binary, '-c', w.path ],
		env: { SSL_CERT_FILE: '/etc/ssl/certs/ca-certificates.crt' }, bound_if: 'eth1',
		endpoint: { addr: '185.199.0.10', port: 443 }, envelope: [], ...(extra || {}) };
}

// ── the fake nft: a kernel with at most one `inet burrow` table ──────────
let kernel = null;          // the table's text, or null
let calls = [];             // every nft invocation: [ args... ]
let loads = [];             // every batch loaded
let fail_loads = 0;         // the next n loads fail
let fail_full_only = false; // loads of a full batch fail, the fallback loads
let quiet_reads = [];       // the nft reads asked with their complaints discarded
PUB.io.nft = function(args, quiet) {
	push(calls, args);
	if (quiet)
		push(quiet_reads, join(' ', args));
	if (args[0] == '-f') {
		let batch = readfile(args[1]);
		if (fail_loads > 0) {
			fail_loads--;
			return { code: 1, stdout: '', stderr: 'Error: Could not process rule' };
		}
		if (fail_full_only && has(batch, 'protect_pairs'))
			return { code: 1, stdout: '', stderr: 'Error: Could not process rule' };
		push(loads, batch);
		kernel = replace(batch, /^table inet burrow \{\}\ndelete table inet burrow\n/, '');
		return { code: 0, stdout: '' };
	}
	if (args[0] == 'list' && args[1] == 'table')
		return kernel ? { code: 0, stdout: kernel } : { code: 1, stdout: '', stderr: 'No such file or directory' };
	if (args[0] == 'list' && args[1] == 'counter') {
		let want = args[4];
		return (kernel && has(kernel, 'counter ' + want + ' {')) ? { code: 0, stdout: want } : { code: 1, stdout: '' };
	}
	if (args[0] == 'delete' && args[1] == 'table') {
		if (!kernel)
			return { code: 1, stdout: '' };
		kernel = null;
		return { code: 0, stdout: '' };
	}
	return { code: 1, stdout: '' };
};
let dump = { interface: [
	{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1' }
] };
PUB.io.netifd_dump = function() { return dump; };
// The router's local networks (routing.forward_locals over the kernel),
// as the publisher asks for them: what was asked, and what is answered.
let locals_asked = [];
let locals_answer = [];
PUB.io.locals = function(uci, data, extra) {
	push(locals_asked, { data: data, extra: extra });
	return locals_answer;
};
PUB.io.service_list = function() {
	push(svc_calls, 'list');
	if (procd_down)
		return null;
	let out = {};
	for (let k, v in procd)
		out[k] = { ...v };
	return out;
};
let kernel_at_set = null;   // the kernel's table when procd was last set
PUB.io.service_set = function(payload) {
	push(svc_calls, 'set ' + join(',', sort(keys(payload.instances))));
	kernel_at_set = kernel;
	if (set_fails)
		return false;
	for (let k, v in procd)
		if (payload.instances[k] == null || sprintf('%J', payload.instances[k].command) != sprintf('%J', v.command)) {
			proc_gone(v.pid);
			delete procd[k];
		}
	for (let k, i in payload.instances)
		if (procd[k] == null) {
			let pid = next_pid++;
			if (pre_exec != null) {
				proc_write(pid, [ '/sbin/procd' ], 0);
				push(pending_exec, { pid: pid, left: pre_exec.after, cmd: pre_exec.cmd || i.command,
					uid: (pre_exec.uid != null) ? pre_exec.uid : as_uid });
			} else
				proc_write(pid, i.command, as_uid);
			procd[k] = { running: true, pid: pid, command: i.command, respawn: {} };
		}
	return true;
};
PUB.io.service_delete = function() { push(svc_calls, 'delete'); procd = {}; return true; };
PUB.io.kill = function(pid, sig) { push(svc_calls, 'kill ' + pid + ' ' + sig); proc_gone(pid); return true; };
PUB.io.mono_ms = () => clock_ms;
PUB.io.sleep = function(ms) {
	clock_ms += ms;
	pending_exec = filter(pending_exec, function(x) {
		if (x.left == null || --x.left > 0)
			return true;
		if (stat(PROC + '/' + x.pid) != null)
			proc_write(x.pid, x.cmd, x.uid);
		return false;
	});
};
PUB.io.delete_tun = function(dev) { push(svc_calls, 'deltun ' + dev); return true; };
PUB.io.forget_tun = function(iface) { push(svc_calls, 'forget ' + iface); return true; };
let removal_held = false;    // the package's removal hold (burrow.common uninstall_held)
PUB.io.uninstalling = () => removal_held;
// Where the removal that set the hold is (burrow.common removal_state):
// 'running', 'ended' (its last step recorded that it went through) or
// 'pending' (failed, or cut short by a reboot).
let removal_now = 'running';
PUB.io.removal_state = () => removal_held ? removal_now : null;
PUB.io.stop_deadline_ms = 300;

const TUNNEL_DIR = getenv('BURROW_TUNNEL_DIR');
const STATE = getenv('BURROW_STATE_DIR');
function reset() {
	kernel = null;
	calls = [];
	quiet_reads = [];
	loads = [];
	fail_loads = 0;
	fail_full_only = false;
	popen('rm -rf ' + TUNNEL_DIR + ' ' + STATE + '/tunnels.json ' + STATE + '/nft').close();
	PUB.io.after_apply = null;
	procd_reset();
}
// The claims of the publication the kernel holds, from pubstate's snapshot.
function published_claims() {
	let raw = readfile(getenv('BURROW_TUNNEL_DIR') + '/pubstate.json');
	let ps = raw ? json(raw) : null;
	let m = (ps && type(ps.snapshot) == 'string') ? json(ps.snapshot) : null;
	return (m && type(m.claims) == 'array') ? m.claims : [];
}
// Whether device `d` is guarded in the kernel for tunnel `t`'s instance.
function pub(d, t) {
	return guarded(kernel, d) && length(filter(published_claims(), (c) => c.dev == d && c.tun == t)) > 0;
}
// Whether anything is published for tunnel `t`.
function pub_tun(t) {
	return kernel != null && length(filter(published_claims(), (c) => c.tun == t)) > 0;
}
function nft_loads() {
	return length(filter(calls, (c) => c[0] == '-f'));
}
function pubstate() {
	let raw = readfile(TUNNEL_DIR + '/pubstate.json');
	return raw ? json(raw) : null;
}
function put_pubstate(ps) {
	mkdir(TUNNEL_DIR);
	writefile(TUNNEL_DIR + '/pubstate.json', sprintf('%J', ps));
}
function put_intent(iface, intent) {
	mkdir(TUNNEL_DIR);
	mkdir(TUNNEL_DIR + '/' + iface);
	writefile(TUNNEL_DIR + '/' + iface + '/intent.json', sprintf('%J', intent));
}

function network(extra) {
	let n = {
		lan: { '.type': 'interface', proto: 'static', device: 'br-lan' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
		kids: { '.type': 'interface', proto: 'static', device: 'br-kids' },
		iot: { '.type': 'interface', proto: 'static', device: 'br-iot' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
		pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', addresses: [ '172.16.219.2/32' ] },
		pv_two: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', addresses: [ '172.16.219.3/32' ] },
		wg0: { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow' }
	};
	for (let k, v in (extra || {}))
		if (v == null)
			delete n[k];
		else
			n[k] = v;
	return n;
}
function config(burrow, net) {
	global.MOCK_UCI = {
		burrow: burrow,
		network: net || network(),
		firewall: {
			zl: { '.type': 'zone', name: 'lan', network: [ 'lan', 'guest', 'kids', 'iot' ] },
			zw: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] }
		},
		dhcp: {}
	};
	return cursor();
}
const MAIN = { '.type': 'instance', interface: 'pv_main', enabled: '1', source_network: [ 'guest' ],
	routing_table: 'pv_main', vpn_dns: 'filtering' };
const TWO = { '.type': 'instance', interface: 'pv_two', enabled: '1', source_network: [ 'kids' ],
	routing_table: 'pv_two', vpn_dns: 'filtering' };
const WG = { '.type': 'instance', interface: 'wg0', enabled: '1', source_network: [ 'iot' ], routing_table: 'wgt' };

// ── the run directory, as the publisher makes it ─────────────────────────
// root:root 0710 whatever the umask (this child runs under umask 077): the
// stop of an engine goes through it only as only root can write to it.
{
	reset();
	config({ main: MAIN });
	require('fs').popen('rm -rf ' + TUNNEL_DIR).close();
	PUB.publish('update');
	let st = stat(TUNNEL_DIR);
	ok('the publisher makes the run directory 0710, whatever the umask', st != null && (st.mode & 0o7777) == 0o710,
		st ? sprintf('%o', st.mode & 0o7777) : null);
}

// ── nothing to protect: nothing is done to nft at all ────────────────────
{
	reset();
	config({ wgonly: WG });
	for (let mode in [ 'boot', 'update', 'uninstall' ]) {
		let r = PUB.publish(mode);
		ok('a WireGuard-only router, ' + mode + ': succeeds', r.ok === true, r);
	}
	ok('a WireGuard-only router: no nft command is run in any mode', length(calls) == 0, calls);
	ok('a WireGuard-only router: procd is not asked about engines in any mode', length(svc_calls) == 0, svc_calls);
	ok('and no table exists', kernel == null);
	ok('and nothing is persisted as published', !(pubstate() || {}).published, pubstate());
	reset();
	config({ main: { ...MAIN, enabled: '0' } });
	PUB.publish('boot');
	PUB.publish('update');
	ok('a disabled process instance, boot and update: no nft command', length(calls) == 0, calls);
	reset();
	config({ main: { ...MAIN, source_network: null } });
	PUB.publish('update');
	ok('an enabled process instance with no claims (a draft): no nft command', length(calls) == 0, calls);
}

// ── a publication from the committed configuration ───────────────────────
{
	reset();
	config({ main: MAIN, wgonly: WG });
	let r = PUB.publish('update');
	ok('an enabled process instance: published', r.ok === true && r.loaded == 'full', r);
	ok('one batch loaded', nft_loads() == 1, calls);
	ok('it guards the claimed network\'s device, which forwards nothing before its claims are committed',
		guarded(loads[0], 'br-guest') && !has(loads[0], '"br-guest" . "pv_main"') &&
		!has(loads[0], '"pv_main" . "br-guest"'), loads[0]);
	ok('and nothing of the WireGuard instance\'s networks', !has(loads[0], 'br-iot'), loads[0]);
	ok('the batch names epoch 1 and passes the static check', has(loads[0], 'counter burrow_epoch_1 {') &&
		length(G.check(loads[0])) == 0, G.check(loads[0]));
	let ps = pubstate();
	ok('pubstate: epoch 1, published, the last safe claim', ps && ps.epoch == 1 && ps.published === true &&
		sprintf('%J', ps.instances.main.last_safe_claims) == sprintf('%J', [ { net: 'guest', dev: 'br-guest' } ]), ps);
	ok('a copy of the batch is kept for diagnosis', readfile(STATE + '/nft/burrow.nft') == loads[0]);
	let st = stat(TUNNEL_DIR + '/pubstate.json');
	ok('pubstate is private to root', st && (st.perm & 0o077) == 0, st);
	ok('no DNS resolver is published without one known (DNS to the router is refused instead)',
		!has(loads[0], '" : '), loads[0]);
}

// ── an unchanged publication loads nothing ───────────────────────────────
{
	let before = nft_loads();
	for (let i = 0; i < 100; i++)
		PUB.publish('update');
	ok('100 unchanged publications: 0 nft loads', nft_loads() == before, nft_loads() - before);
	ok('and the epoch stays', pubstate().epoch == 1);
	// The table was flushed by hand: the epoch counter is gone, so the next
	// publication loads again.
	kernel = null;
	let r = PUB.publish('update');
	ok('a table gone from the kernel is published again', r.loaded == 'full' && nft_loads() == before + 1 &&
		has(kernel, 'counter burrow_epoch_2 {'), r);
}

// ── a committed claim forwards into its tunnel ───────────────────────────
{
	reset();
	config({ main: MAIN, wgonly: WG });
	PUB.publish('update');
	commit('main');
	PUB.publish('update');
	ok('committed: the device forwards into the instance\'s tunnel only, both ways', guarded(kernel, 'br-guest') &&
		has(kernel, '"br-guest" . "pv_main"') && has(kernel, '"pv_main" . "br-guest"') &&
		length(match(kernel, /"br-guest" \. "/g) || []) == 1, kernel);
	ok('and the static check accepts the pairs of committed claims', length(G.check(loads[-1])) == 0,
		G.check(loads[-1]));
	config({ main: { ...MAIN, source_network: [ 'guest', 'kids' ] } });
	PUB.publish('update');
	ok('a claim set that changes is no longer committed: no pair, both devices guarded',
		guarded(kernel, 'br-guest') && !has(kernel, '" . "pv_main"') && pubstate().instances.main.activated_epoch == null,
		[ kernel, pubstate() ]);
}

// ── whoever asks, every instance's claims are published ──────────────────
{
	reset();
	config({ main: MAIN, two: TWO });
	PUB.publish('update', { caller: 'main' });
	ok('a publication asked for by one instance carries the other\'s claims too',
		guarded(kernel, 'br-guest') && guarded(kernel, 'br-kids'), kernel);
	commit('two');
	PUB.publish('update', { caller: 'two' });
	ok('and so does the next one, asked for by the other, with only the committed one\'s pair',
		guarded(kernel, 'br-guest') && guarded(kernel, 'br-kids') && has(kernel, '"br-kids" . "pv_two"') &&
		!has(kernel, '"br-guest" . "pv_main"'), kernel);
}

// ── claim admission decides what is published ────────────────────────────
{
	reset();
	config({ main: { ...MAIN, source_network: [ 'guest', 'wan' ] } });
	let r = PUB.publish('update');
	ok('a WAN source network is refused by admission and never published', !has(kernel, '"eth1"') &&
		has(kernel, '"br-guest"'), kernel);
	let ps = pubstate();
	ok('the refusal is recorded with its reason', ps.instances.main.claim_refused && ps.instances.main.claim_refused[0].net ==
		'wan' && index(ps.instances.main.claim_refused[0].why, 'dhcp') >= 0, ps.instances.main);
	// The guest's device disappears from the configuration: the last safe
	// claim stays published.
	config({ main: MAIN }, network({ guest: { '.type': 'interface', proto: 'static' } }));
	PUB.publish('update');
	ok('a claim whose device disappeared: the last safe claim stays published', has(kernel, '"br-guest"'), kernel);
	ok('and the refusal says why', index(sprintf('%J', pubstate().instances.main.claim_refused), 'guest') >= 0,
		pubstate().instances.main);
	// A newly claimed network that is refused was never safe: not published.
	config({ main: { ...MAIN, source_network: [ 'guest', 'kids', 'wan' ] }, two: TWO });
	PUB.publish('update');
	ok('a device another instance claims is not published for this one', !pub('br-kids', 'pv_main'), kernel);
	// A network taken out of the claims is no longer protected.
	config({ main: { ...MAIN, source_network: [ 'kids' ] } });
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({ main: { ...MAIN, source_network: [ 'iot' ] } });
	PUB.publish('update');
	ok('a network taken out of the claims is released, the new one published', !has(kernel, '"br-guest"') &&
		has(kernel, '"br-iot"'), kernel);
}

// ── releasing ────────────────────────────────────────────────────────────
{
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({ main: { ...MAIN, enabled: '0' } });
	let r = PUB.publish('update');
	ok('a disabled instance with nothing of its engine left: released, the table deleted', kernel == null &&
		r.loaded == 'deleted', r);
	ok('and pubstate no longer holds it', pubstate().instances.main == null && pubstate().published === false,
		pubstate());
	let before = length(calls);
	PUB.publish('update');
	ok('after that, nothing is run against nft again', length(calls) == before, slice(calls, before));

	reset();
	config({ main: MAIN });
	PUB.publish('update');
	writefile(STATE + '/tunnels.json', sprintf('%J', { pv_main: { iface: 'pv_main', kind: 'process',
		state: 'stopping' } }));
	config({ main: { ...MAIN, enabled: '0' } });
	PUB.publish('update');
	ok('a disabled instance whose engine is still owned: its guards stay', guarded(kernel, 'br-guest') &&
		!has(kernel, '"br-guest" . "pv_main"'), kernel);
	let ps = pubstate();
	ps.instances.main.stop_debt = 'the engine did not stop';
	put_pubstate(ps);
	unlink(STATE + '/tunnels.json');
	PUB.publish('update');
	ok('a disabled instance with a stop debt: its guards stay', guarded(kernel, 'br-guest'), kernel);

	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({});
	PUB.publish('update');
	ok('an instance deleted from the configuration: released', kernel == null, kernel);

	reset();
	config({ main: MAIN });
	PUB.publish('update');
	let u = PUB.publish('uninstall');
	ok('uninstall releases every claim and deletes the table', u.ok && kernel == null && !pubstate().published, u);
}

// ── a batch that does not load ───────────────────────────────────────────
{
	reset();
	config({ main: MAIN });
	fail_full_only = true;
	let r = PUB.publish('update');
	ok('a full batch that fails: the minimal one is loaded instead', r.ok === true && r.loaded == 'fallback' &&
		has(kernel, 'set protected_devs') && !has(kernel, 'protect_pairs') && !has(kernel, 'engine_ep4') &&
		has(kernel, 'meta skuid 427 jump engine_egress'), r);
	ok('and pubstate says degraded', pubstate().degraded === true);
	fail_full_only = false;
	r = PUB.publish('update');
	ok('the next publication loads the full batch again, though nothing changed', r.loaded == 'full' &&
		has(kernel, 'protect_pairs') && pubstate().degraded === false, r);

	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({ main: MAIN, two: TWO });
	fail_loads = 2;
	r = PUB.publish('update');
	ok('both batches failing: an error, and the kernel keeps what it had', r.ok === false &&
		has(kernel, 'counter burrow_epoch_1 {') && !has(kernel, 'br-kids'), r);
	ok('and the published epoch is not advanced', pubstate().epoch == 1, pubstate());
}

// ── the epoch is the batch's ─────────────────────────────────────────────
{
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({ main: MAIN, two: TWO });
	PUB.io.after_apply = function() { die('crash after the batch was applied'); };
	let crashed = false;
	try {
		PUB.publish('update');
	} catch (e) {
		crashed = true;
	}
	PUB.io.after_apply = null;
	ok('a crash after the batch was applied: the kernel has epoch 2, pubstate still says 1', crashed &&
		has(kernel, 'counter burrow_epoch_2 {') && pubstate().epoch == 1, pubstate());
	let r = PUB.publish('update');
	ok('the next publication completes with an epoch past both', r.ok && has(kernel, 'counter burrow_epoch_3 {') &&
		pubstate().epoch == 3, r);
	ok('and the lock was let go by the crashed one', r.ok === true);
}

// The very first publication stopped right after its load: pubstate already
// said a table may be there, so once nothing is to be protected any more the
// table is looked for and deleted.
{
	reset();
	config({ main: MAIN });
	PUB.io.after_apply = function() { die('crash after the first load'); };
	try {
		PUB.publish('update');
	} catch (e) {}
	PUB.io.after_apply = null;
	ok('a first publication stopped after its load: the table is in the kernel', has(kernel, '"br-guest"'));
	config({ main: { ...MAIN, enabled: '0' } });
	PUB.publish('update');
	ok('and the next publication, with nothing to protect, deletes it', kernel == null, kernel);
}

// ── boot renders from the configuration, never from a stored file ────────
{
	reset();
	config({ main: MAIN });
	mkdir(STATE + '/nft');
	writefile(STATE + '/nft/burrow.nft', 'table inet burrow {}\ndelete table inet burrow\ntable inet burrow {\n' +
		'\tset protected_devs {\n\t\ttype ifname\n\t\telements = { "STALE" }\n\t}\n}\n');
	let r = PUB.publish('boot');
	ok('boot with a committed claim and no allocation, ownership or pubstate: the guards load, nothing forwards',
		r.ok && guarded(kernel, 'br-guest') && !has(kernel, '"br-guest" . "pv_main"'), [ r, kernel ]);
	ok('rendered from the configuration, not from the stored copy', !has(kernel, 'STALE'), kernel);
	// An instance whose interface is not written yet (claims committed, the
	// registration not done) is a process instance by its option.
	reset();
	config({ main: { ...MAIN, tunnel: 'process' } }, network({ pv_main: null }));
	r = PUB.publish('boot');
	ok('a claim committed before the interface exists is protected at boot', guarded(kernel, 'br-guest'), kernel);
}

// ── engines ──────────────────────────────────────────────────────────────
{
	reset();
	config({ main: MAIN });
	const INTENT = ready_intent('pv_main', { dns4: '94.140.14.14' });
	put_intent('pv_main', INTENT);
	PUB.publish('update');
	ok('an intent to run with claims not yet activated: no engine admitted', !has(kernel, '185.199.0.10'), kernel);
	ok('but the engine filter is there, admitting nothing', has(kernel, 'meta skuid 427 jump engine_egress'), kernel);
	ok('and the resolver from the intent is published for the claimed network',
		has(kernel, '"br-guest" : 94.140.14.14'), kernel);
	let ps = pubstate();
	ps.instances.main.activated_epoch = ps.epoch;
	put_pubstate(ps);
	PUB.publish('update');
	ok('activated claims: the engine is admitted, its endpoint and bound device in the filter',
		has(kernel, '185.199.0.10 . 443') && has(kernel, 'set engine_if {\n\t\ttype ifname\n\t\telements = { "eth1" }'),
		kernel);
	ps = pubstate();
	ps.instances.main.stop_debt = 'pending';
	put_pubstate(ps);
	PUB.publish('update');
	ok('a stop debt: not admitted', !has(kernel, '185.199.0.10'), kernel);
	ps = pubstate();
	delete ps.instances.main.stop_debt;
	ps.instances.main.backoff_until = time() + 600;
	put_pubstate(ps);
	PUB.publish('update');
	ok('backed off: not admitted', !has(kernel, '185.199.0.10'), kernel);
	ps = pubstate();
	delete ps.instances.main.backoff_until;
	put_pubstate(ps);
	put_intent('pv_main', { ...INTENT, run: false });
	PUB.publish('update');
	ok('an intent not to run: not admitted', !has(kernel, '185.199.0.10'), kernel);
	// The stop deleted that generation's configuration; the reconcile
	// writes it again before it asks to run.
	put_intent('pv_main', ready_intent('pv_main', { dns4: '94.140.14.14' }));
	PUB.publish('update');
	ok('and admitted again once it runs', has(kernel, '185.199.0.10'), kernel);
	// The claims are remapped (another network): activation starts over.
	config({ main: { ...MAIN, source_network: [ 'iot' ] } });
	PUB.publish('update');
	ok('claims that change lose their activation: the engine is no longer admitted', !has(kernel, '185.199.0.10') &&
		pubstate().instances.main.activated_epoch == null, pubstate().instances.main);
	// No engine user: no engine filter at all, and no engine.
	reset();
	writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
	config({ main: MAIN });
	put_intent('pv_main', INTENT);
	PUB.publish('update');
	ok('no engine user: no engine filter and no engine', !has(kernel, 'skuid') && has(kernel, '"br-guest"'), kernel);
	writefile(ROOT + '/etc/passwd', PASSWD);
}

// ── the router's local networks, and the networks whose DNS is off ───────
// A protected network forwards to and from the router's local networks
// (routing.forward_locals): they are published with the claims, read with
// netifd's answer, the engines' bound devices counted as uplinks; a change
// of them is a new table. A network whose instance's VPN DNS is off (the
// setting: off, unset or empty) is not in protect_dns_devs, whatever the
// intent: one to run, one to stop with the claims held, none at all.
{
	reset();
	locals_asked = [];
	locals_answer = [ { dev: 'br-lan', net: '192.168.1.0/24' }, { dev: 'eth1', net: '192.168.100.0/24' } ];
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main', { dns4: '94.140.14.14' }));
	PUB.publish('update');
	commit('main');
	let r = PUB.publish('update');
	ok('the local networks are published in protect_local4', r.loaded == 'full' &&
		has(kernel, 'set protect_local4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t\telements = { ' +
			'"br-lan" . 192.168.1.0/24, "eth1" . 192.168.100.0/24 }'), kernel);
	ok('asked with netifd\'s answer and the engine\'s bound device as an uplink',
		length(locals_asked) > 0 && locals_asked[-1].data === dump &&
		index(locals_asked[-1].extra || [], 'eth1') >= 0, locals_asked[-1]);
	ok('and the batch passes the check against its model', length(G.check(loads[-1])) == 0, G.check(loads[-1]));
	// The protected network's own prefixes come from the same answer: a
	// refusal is answered only to a source of that network, and the
	// router's own packets into it leave only by its device.
	let saved_dump = dump;
	let before = pubstate().epoch;
	dump = { interface: [ ...saved_dump.interface,
		{ interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '192.168.3.1', mask: 24 } ],
			'ipv6-prefix-assignment': [ { address: 'fd00:3::', mask: 64 } ] },
		{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] } ] };
	r = PUB.publish('update');
	ok('the protected network\'s own prefixes are published, from netifd\'s answer, and only the claimed device\'s',
		r.loaded == 'full' && pubstate().epoch == before + 1 &&
		has(kernel, 'set protect_own4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t\telements = { "br-guest" . 192.168.3.0/24 }') &&
		has(kernel, 'set protect_own6 {\n\t\ttype ifname . ipv6_addr\n\t\tflags interval\n\t\telements = { "br-guest" . fd00:3::/64 }') &&
		has(kernel, 'set protect_nets4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 192.168.3.0/24 }') &&
		length(G.check(loads[-1])) == 0, [ r, kernel ]);
	dump.interface[1]['ipv4-address'] = [ { address: '192.168.33.1', mask: 24 } ];
	r = PUB.publish('update');
	ok('a change of them is a new table', r.loaded == 'full' && pubstate().epoch == before + 2 &&
		has(kernel, '"br-guest" . 192.168.33.0/24'), [ r, kernel ]);
	dump = saved_dump;
	r = PUB.publish('update');
	ok('and without them the sets are empty: no refusal is answered', r.loaded == 'full' &&
		has(kernel, 'set protect_own4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t}'), kernel);
	// The devices of the engine's envelope (what its own packets leave by,
	// besides the bound device) are uplinks as well.
	put_intent('pv_main', ready_intent('pv_main', { dns4: '94.140.14.14',
		envelope: [ { dev: 'wwan0', addr: '185.199.0.10', port: 443 } ] }));
	PUB.publish('update');
	ok('an engine\'s envelope devices are uplinks too', length(locals_asked) > 0 &&
		index(locals_asked[-1].extra || [], 'wwan0') >= 0 && index(locals_asked[-1].extra || [], 'eth1') >= 0,
		locals_asked[-1]);
	put_intent('pv_main', ready_intent('pv_main', { dns4: '94.140.14.14' }));
	PUB.publish('update');
	let n = nft_loads();
	PUB.publish('update');
	ok('unchanged local networks: nothing loaded', nft_loads() == n);
	locals_answer = [ { dev: 'br-lan', net: '192.168.1.0/24' }, { dev: 'br-new', net: '10.9.0.0/24' },
		{ dev: 'eth1', net: '192.168.100.0/24' } ];
	r = PUB.publish('update');
	ok('a local network that appears (a new bridge): a new table with it', nft_loads() == n + 1 &&
		has(kernel, '"br-new" . 10.9.0.0/24'), kernel);
	locals_answer = [ { dev: 'br-lan', net: '192.168.1.0/24' } ];
	PUB.publish('update');
	ok('one that goes: a new table without it', nft_loads() == n + 2 && !has(kernel, 'br-new') &&
		!has(kernel, '"eth1" . 192.168.100.0/24'), kernel);
	ok('the DNS of a network whose instance has a provider variant is guarded',
		has(kernel, 'set protect_dns_devs {\n\t\ttype ifname\n\t\telements = { "br-guest" }'), kernel);
	let dns_set = function(v) {
		let c = cursor();
		if (v == null)
			c.delete('burrow', 'main', 'vpn_dns');
		else
			c.set('burrow', 'main', 'vpn_dns', v);
		c.commit('burrow');
	};
	let dns_none = (k) => guarded(k, 'br-guest') && has(k, 'set protect_dns_devs {\n\t\ttype ifname\n\t}') &&
		!has(k, '"br-guest" : ');
	let T = require('burrow.tunnel');
	ok('VPN DNS off is off, unset or empty, and nothing else', T.dns_off({ vpn_dns: 'off' }) && T.dns_off({}) &&
		T.dns_off({ vpn_dns: '' }) && T.dns_off(null) && !T.dns_off({ vpn_dns: 'filtering' }) && !T.dns_off({ vpn_dns: 'Off' }));
	dns_set('off');
	put_intent('pv_main', ready_intent('pv_main', { dns: 'off' }));
	PUB.publish('update');
	ok('VPN DNS off, running: the network stays guarded, its DNS is not touched', dns_none(kernel), kernel);
	put_intent('pv_main', { run: false, reason: 'preflight: the engine user fails its check' });
	PUB.publish('update');
	ok('VPN DNS off, stopped with the claims held: its DNS is still not touched', dns_none(kernel), kernel);
	unlink(TUNNEL_DIR + '/pv_main/intent.json');
	PUB.publish('update');
	ok('VPN DNS off, no intent at all: still not touched', dns_none(kernel), kernel);
	put_intent('pv_main', ready_intent('pv_main', { dns4: '94.140.14.14' }));
	PUB.publish('update');
	ok('VPN DNS off while an older intent still names a resolver: not touched (the setting decides)',
		dns_none(kernel), kernel);
	dns_set(null);
	put_intent('pv_main', { run: false, reason: 'preflight: the engine user fails its check' });
	PUB.publish('update');
	ok('VPN DNS unset, stopped: off as well', dns_none(kernel), kernel);
	dns_set('');
	PUB.publish('update');
	ok('VPN DNS empty, stopped: off as well', dns_none(kernel), kernel);
	dns_set('filtering');
	PUB.publish('update');
	ok('a variant, stopped with the claims held: its DNS is guarded (refused at the router)',
		has(kernel, 'set protect_dns_devs {\n\t\ttype ifname\n\t\telements = { "br-guest" }'), kernel);
	put_intent('pv_main', ready_intent('pv_main', { dns: 'off' }));
	PUB.publish('update');
	ok('a variant while an older intent still says off, no resolver known: guarded (refused at the router)',
		has(kernel, 'set protect_dns_devs {\n\t\ttype ifname\n\t\telements = { "br-guest" }'), kernel);
	// netifd has not answered at boot: the claims are cut off, no local
	// network is asked for.
	reset();
	locals_asked = [];
	config({ main: MAIN });
	let saved = dump;
	dump = null;
	r = PUB.publish('boot');
	ok('at boot before netifd answers: the minimal table, no local network asked for',
		r.loaded == 'boot' && !has(kernel, 'protect_local4') && length(locals_asked) == 0, [ r, locals_asked ]);
	dump = saved;
	locals_answer = [];
}

// ── the engines service ──────────────────────────────────────────────────
// procd is made to run exactly the admitted engines; what runs is checked
// once procd names it; an engine is stopped through the stop protocol.
{
	let has_call = (c) => index(svc_calls, c) >= 0;
	let activate = function() {
		let ps = pubstate();
		ps.instances.main.activated_epoch = ps.epoch;
		put_pubstate(ps);
	};
	let own = () => json(readfile(STATE + '/tunnels.json') || '{}');
	reset();
	config({ main: MAIN });
	let i1 = ready_intent('pv_main');
	put_intent('pv_main', i1);
	PUB.publish('update');
	ok('claims not activated: procd runs no engine', !length(keys(procd)), procd);
	activate();
	let r = PUB.publish('update');
	let pid1 = procd.pv_main ? procd.pv_main.pid : null;
	ok('activated: procd is set to run the engine with its command line', pid1 != null && has_call('set pv_main') &&
		procd.pv_main.command[2] == i1.argv[2], [ svc_calls, procd ]);
	let e = pubstate().instances.main.engine;
	ok('the engine is set in procd only once the table that carries it (its endpoint, this publication) is in the kernel',
		kernel_at_set != null && has(kernel_at_set, '185.199.0.10') &&
		has(kernel_at_set, 'counter burrow_epoch_' + pubstate().epoch + ' {'), kernel_at_set);
	ok('its process passed the check after the start, and its identity is recorded', type(e) == 'object' &&
		e.pid == pid1 && e.gen == i1.gen && e.start != null && e.boot != null, e);
	ok('the ownership record says the engine user\'s engine is active', own().pv_main != null &&
		own().pv_main.state == 'active' && own().pv_main.uid == 427 && own().pv_main.kind == 'process', own());
	svc_calls = [];
	PUB.publish('update');
	ok('an unchanged publication sets nothing and the engine keeps running', !length(filter(svc_calls,
		(c) => substr(c, 0, 3) == 'set')) && procd.pv_main.pid == pid1, svc_calls);

	// A new generation: the old engine is stopped first, the new one only
	// started after; a process of the old generation that procd respawned
	// behind its back is found and stopped too.
	let stray = 4999;
	proc_write(stray, i1.argv, 427);
	let i2 = ready_intent('pv_main', null, 'the next configuration of pv_main\n');
	put_intent('pv_main', i2);
	svc_calls = [];
	r = PUB.publish('update');
	let drop = index(svc_calls, 'set '), start = index(svc_calls, 'set pv_main');
	ok('a new generation: the old engine goes off the service before the new one is set', drop >= 0 && start > drop,
		svc_calls);
	ok('the old generation\'s respawned process is found and stopped', has_call('kill ' + stray + ' TERM') &&
		stat(PROC + '/' + stray) == null, svc_calls);
	ok('the old generation\'s configuration is deleted, the new one kept', stat(i1.argv[2]) == null &&
		stat(i2.argv[2]) != null);
	ok('the new engine runs with the new configuration', procd.pv_main.command[2] == i2.argv[2] &&
		pubstate().instances.main.engine.gen == i2.gen, [ procd, pubstate().instances.main ]);

	// A stop that cannot be finished: a debt, and the new generation is not
	// started while it lasts.
	let immortal = 5555;
	proc_write(immortal, i2.argv, 427);
	let real_kill = PUB.io.kill;
	PUB.io.kill = function(pid, sig) { push(svc_calls, 'kill ' + pid + ' ' + sig); if (pid != immortal) proc_gone(pid); return true; };
	let i3 = ready_intent('pv_main', null, 'a third configuration of pv_main\n');
	put_intent('pv_main', i3);
	svc_calls = [];
	r = PUB.publish('update');
	ok('a stop that does not finish: a stop debt, and the new generation is not started', r.engines != null &&
		pubstate().instances.main.stop_debt != null && !has_call('set pv_main') && procd.pv_main == null,
		[ r, svc_calls, pubstate().instances.main ]);
	ok('and its configuration is kept while the engine may run', stat(i2.argv[2]) != null);
	PUB.io.kill = real_kill;
	proc_gone(immortal);
	put_intent('pv_main', ready_intent('pv_main', null, 'a third configuration of pv_main\n'));
	r = PUB.publish('update');
	ok('once it is gone, the next publication pays the debt and starts the new generation',
		pubstate().instances.main.stop_debt == null && procd.pv_main != null && procd.pv_main.command[2] == i3.argv[2],
		[ r, pubstate().instances.main ]);

	// A process that is not what was started: stopped at once, and its
	// generation refused.
	reset();
	config({ main: MAIN });
	let i4 = ready_intent('pv_main');
	put_intent('pv_main', i4);
	PUB.publish('update');
	activate();
	as_uid = 1000;
	r = PUB.publish('update');
	let inst = pubstate().instances.main;
	ok('an engine that runs as another user: refused after its start, and stopped', inst.refused != null &&
		inst.refused.gen == i4.gen && procd.pv_main == null && inst.engine == null, [ inst, procd ]);
	as_uid = 427;
	svc_calls = [];
	PUB.publish('update');
	ok('and that generation is not admitted again', procd.pv_main == null && !has(kernel, '185.199.0.10'), svc_calls);
	// The reconcile writes the same generation again (same render): still
	// refused, not restarted.
	let i4b = ready_intent('pv_main');
	put_intent('pv_main', i4b);
	svc_calls = [];
	PUB.publish('update');
	ok('nor once its configuration is written again', i4b.gen == i4.gen && procd.pv_main == null &&
		!has_call('set pv_main'), [ svc_calls, procd ]);

	// procd forks, sets the child's groups, gid and uid, and execs only
	// then: until the exec its /proc shows procd's command line and, for a
	// moment, root's uids. The process is judged once it is the engine;
	// what it becomes is judged as strictly as before.
	let started = function(p, around) {
		reset();
		config({ main: MAIN });
		let i = ready_intent('pv_main');
		put_intent('pv_main', i);
		PUB.publish('update');
		activate();
		pre_exec = p;
		let t0 = clock_ms;
		let r = around ? around(() => PUB.publish('update')) : PUB.publish('update');
		return { i: i, r: r, inst: pubstate().instances.main, waited: clock_ms - t0 };
	};
	let x = started({ after: 3 });
	ok('caught before procd\'s exec (procd\'s command line, root\'s uids): waited for, then admitted as the engine',
		x.inst.refused == null && type(x.inst.engine) == 'object' && x.inst.engine.gen == x.i.gen &&
		procd.pv_main != null && x.inst.engine.pid == procd.pv_main.pid && x.waited < 1000, [ x.inst, x.waited ]);
	ok('and it is recorded with the pid procd named, its start unchanged by the exec',
		type(x.inst.engine) == 'object' && procd.pv_main != null &&
		x.inst.engine.start == E.identity(procd.pv_main.pid).start, x.inst.engine);
	// A wait that does not end with the engine or with something else
	// (procd's child has not exec'd yet) is not a judgement: nothing is
	// recorded as the engine, the process is left to procd, and the next
	// publication looks at it again. Only so many full waits, then refused.
	x = started({ after: null });
	let uj = x.inst.unjudged;
	let ms = uj ? match(uj.why, /within ([0-9]+) ms/) : null;
	ok('not exec\'d when the wait runs out: not judged yet, not refused, left running, not the engine',
		x.inst.refused == null && type(uj) == 'object' && uj.gen == x.i.gen && uj.waits == 1 &&
		index(uj.why, 'did not become the engine') >= 0 && procd.pv_main != null && uj.pid == procd.pv_main.pid &&
		x.inst.engine == null, [ x.inst, procd ]);
	ok('and the wait is bounded: 3 s on the monotonic clock, in small steps', ms != null && int(ms[1]) >= 3000 &&
		int(ms[1]) <= 3100 && x.waited >= 3000 && x.waited <= 3100, [ ms, x.waited, uj ]);
	ok('and the publication says it is not judged yet', type(x.r.engines) == 'string' &&
		index(x.r.engines, 'pv_main: the engine is not judged yet') >= 0, x.r);
	let first_pid = procd.pv_main ? procd.pv_main.pid : null;
	let n = 1;
	while (n < 20 && pubstate().instances.main.refused == null) {
		PUB.publish('update');
		n++;
	}
	let inst2 = pubstate().instances.main;
	ok('looked at again by each publication, the same process, then refused after ' + PUB.UNJUDGED_MOST +
		' full waits, and stopped', n == PUB.UNJUDGED_MOST && inst2.refused != null && inst2.refused.gen == x.i.gen &&
		index(inst2.refused.why, 'did not become the engine') >= 0 && index(inst2.refused.why, '/sbin/procd') >= 0 &&
		inst2.unjudged == null && procd.pv_main == null && inst2.engine == null, [ n, inst2, first_pid ]);
	// A slow router: procd's exec comes after the first wait ran out.
	x = started({ after: 70 });
	ok('exec\'d 3.5 s after the fork: not judged by the first publication, left running', x.inst.refused == null &&
		type(x.inst.unjudged) == 'object' && x.inst.engine == null && procd.pv_main != null, x.inst);
	let pid_then = procd.pv_main.pid;
	r = PUB.publish('update');
	inst2 = pubstate().instances.main;
	ok('and admitted by the next one, the same process, with nothing left of the wait',
		inst2.refused == null && inst2.unjudged == null && type(inst2.engine) == 'object' &&
		inst2.engine.pid == pid_then && inst2.engine.gen == x.i.gen && r.ok === true && r.engines == null, [ inst2, r ]);
	x = started({ after: 2, uid: 0 });
	ok('exec\'d as root: still refused after the wait, by its uids', x.inst.refused != null &&
		index(x.inst.refused.why, 'Uid 0/0/0/0') >= 0 && procd.pv_main == null && x.inst.engine == null, x.inst);
	x = started({ after: 2, uid: 1000 });
	ok('exec\'d as another user: refused, by its uids', x.inst.refused != null &&
		index(x.inst.refused.why, 'Uid 1000/1000/1000/1000') >= 0 && procd.pv_main == null, x.inst);
	x = started({ after: 2, cmd: [ D.binary, '-c', '/tmp/elsewhere.toml' ] });
	ok('exec\'d into another command line: not the engine, refused when the wait is over', x.inst.refused != null &&
		index(x.inst.refused.why, 'did not become the engine') >= 0 && procd.pv_main == null, x.inst);
	// The deadline in force cuts the wait short (here 1 s away on a clock
	// that moves with the sleeps).
	{
		let C = require('burrow.common');
		let real_now = C.clock.now;
		C.clock.now = () => clock_ms / 1000.0;
		x = started({ after: null }, (fn) => C.with_deadline(clock_ms / 1000.0 + 1, fn));
		ms = x.inst.unjudged ? match(x.inst.unjudged.why, /within ([0-9]+) ms/) : null;
		ok('never past the deadline in force: 1 s left, the wait ends at 1 s', ms != null && int(ms[1]) >= 1000 &&
			int(ms[1]) < 1100, [ ms, x.inst ]);
		ok('and a wait the deadline cut short is no full wait: not counted toward a refusal',
			x.inst.refused == null && x.inst.unjudged.waits == 0, x.inst);
		// A healthy engine that procd execs 150 ms after the fork, the
		// caller's deadline 100 ms away: not judged, then admitted by the
		// next publication without a deadline.
		x = started({ after: 3 }, (fn) => C.with_deadline(clock_ms / 1000.0 + 0.1, fn));
		ok('a healthy engine, the deadline 100 ms away: not refused, left running', x.inst.refused == null &&
			type(x.inst.unjudged) == 'object' && procd.pv_main != null && x.inst.engine == null, x.inst);
		r = PUB.publish('update');
		inst2 = pubstate().instances.main;
		ok('and the next publication admits it', inst2.refused == null && inst2.unjudged == null &&
			type(inst2.engine) == 'object' && inst2.engine.gen == x.i.gen, [ inst2, r ]);
		x = started({ after: 3 }, (fn) => C.with_deadline(clock_ms / 1000.0 - 1, fn));
		ok('the deadline already past: looked at once, not refused', x.inst.refused == null &&
			type(x.inst.unjudged) == 'object' && x.waited == 0, [ x.inst, x.waited ]);
		C.clock.now = real_now;
		r = PUB.publish('update');
		ok('and the next publication admits it', pubstate().instances.main.refused == null &&
			type(pubstate().instances.main.engine) == 'object', pubstate().instances.main);
		// Many publications cut short never add up to a refusal.
		x = started({ after: null }, (fn) => C.with_deadline(clock_ms / 1000.0 - 1, fn));
		C.clock.now = () => clock_ms / 1000.0;
		for (let k = 0; k < 10; k++)
			C.with_deadline(clock_ms / 1000.0 - 1, () => PUB.publish('update'));
		C.clock.now = real_now;
		ok('ten publications cut short by their deadline: still not refused', pubstate().instances.main.refused == null &&
			procd.pv_main != null, pubstate().instances.main);
	}

	// procd that cannot be asked: nothing is started or stopped, the table
	// is still loaded.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	procd_down = true;
	r = PUB.publish('update');
	ok('procd that cannot be asked: the guards are loaded, the engines say why, nothing is set', r.ok === true &&
		r.engines != null && has(kernel, '185.199.0.10') && !has_call('set pv_main'), [ r, svc_calls ]);
	procd_down = false;
	set_fails = true;
	r = PUB.publish('update');
	ok('procd that does not take the set: the engines say why', r.engines != null && procd.pv_main == null, r);
	set_fails = false;

	// procd gave up on it: backed off, not admitted, taken off the service.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.publish('update');
	procd.pv_main.running = false;
	delete procd.pv_main.respawn;
	PUB.publish('update');
	inst = pubstate().instances.main;
	ok('procd gave up on the engine: it is backed off', type(inst.backoff_until) == 'int' && inst.gave_up_at != null, inst);
	ok('and the give-up records the generation it concerns', inst.gave_up_gen === json(readfile(getenv('BURROW_TUNNEL_DIR') +
		'/pv_main/intent.json')).gen, inst);
	PUB.publish('update');
	ok('and, backed off, it is not admitted and procd no longer runs it', procd.pv_main == null &&
		!has(kernel, '185.199.0.10'), [ procd, kernel ]);
	// The wait: 60 s after the first give-up, doubling with each give-up
	// within an hour of the one before, at most 30 min.
	ok('the first give-up holds the engine back 60 s', inst.backoff_until - inst.gave_up_at == 60 && inst.gave_ups == 1,
		inst);
	ok('the waits double: 60, 120, 240 … and stop at 30 min', sprintf('%J', map([ 1, 2, 3, 4, 5, 6, 7, 8 ],
		(k) => PUB.gave_up_wait(k))) == '[ 60, 120, 240, 480, 960, 1800, 1800, 1800 ]');
	{
		let real_now = PUB.io.now, t = time();
		PUB.io.now = () => t;
		let give_up = function() {
			let ps = pubstate();
			delete ps.instances.main.backoff_until;
			put_pubstate(ps);
			// The reconcile writes the generation's configuration again.
			put_intent('pv_main', ready_intent('pv_main'));
			PUB.publish('update');
			procd.pv_main.running = false;
			delete procd.pv_main.respawn;
			PUB.publish('update');
			return pubstate().instances.main;
		};
		t = inst.gave_up_at + 100;
		let i2 = give_up();
		ok('a second give-up within the hour: 120 s', i2.gave_ups == 2 && i2.backoff_until - i2.gave_up_at == 120, i2);
		t += 3600;
		let i3 = give_up();
		ok('one more than an hour after the last: counted from 1 again (60 s)', i3.gave_ups == 1 &&
			i3.backoff_until - i3.gave_up_at == 60, i3);
		put_intent('pv_main', ready_intent('pv_main'));
		ok('the recovery lifts the wait: the engine is admitted at the next publication', PUB.lift_backoff('main') === true &&
			pubstate().instances.main.backoff_until == null && pubstate().instances.main.gave_ups == 1 &&
			PUB.publish('update') != null && procd.pv_main != null && procd.pv_main.running === true, [ procd,
			pubstate().instances.main ]);
		ok('lifting a wait that is not there changes nothing', PUB.lift_backoff('main') === true &&
			PUB.lift_backoff('nosuch') === true);
		PUB.io.now = real_now;
	}

	// A disable carried out: the engine stopped with the teardown, every
	// configuration deleted, the ownership record gone, and the claims
	// released in the same publication.
	reset();
	config({ main: MAIN });
	let i5 = ready_intent('pv_main');
	put_intent('pv_main', i5);
	PUB.publish('update');
	activate();
	PUB.publish('update');
	ok('before the disable: the engine runs and the guest is guarded', procd.pv_main != null && has(kernel, '"br-guest"'));
	config({ main: { ...MAIN, enabled: '0' } });
	put_intent('pv_main', { run: false, teardown: 'disable' });
	r = PUB.publish('update');
	ok('disabled: the engine is stopped, every configuration deleted, the ownership record gone',
		procd.pv_main == null && stat(i5.argv[2]) == null && own().pv_main == null, [ procd, own() ]);
	ok('and the claims are released in the same publication', !has(kernel, '"br-guest"'), [ r, kernel ]);
	ok('and the rule the core made for its address is taken out, whatever sits under the name',
		has_call('forget pv_main'), svc_calls);

	// A full table that does not load: the minimal one admits no engine.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	fail_full_only = true;
	r = PUB.publish('update');
	fail_full_only = false;
	ok('the minimal table admits no engine: procd runs none', r.loaded == 'fallback' && procd.pv_main == null,
		[ r, procd ]);

	// Uninstall: every engine stopped and the service deleted.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.publish('update');
	put_intent('pv_main', { run: false, teardown: 'delete' });
	PUB.publish('uninstall');
	ok('uninstall: the engine is stopped and the service deleted', procd.pv_main == null && has_call('delete'), svc_calls);

	// The removal is final. Once the package's removal has ended well (its
	// process gone, the end recorded on the mark), a publication asked for
	// afterwards (the hotplug hook's update when netifd sends the tunnel's
	// ifdown, an interface event before the package manager deletes the
	// hook, a boot) claims nothing again, the instance still enabled and
	// listing its network.
	removal_held = true;
	removal_now = 'ended';
	for (let m in [ 'update', 'boot' ]) {
		r = PUB.publish(m);
		ok('after the removal, a publication asked as ' + m + ' claims nothing again: no table, no engine',
			r.ok && r.mode == 'uninstall' && kernel == null && procd.pv_main == null && !pubstate().published,
			[ r, kernel, procd ]);
	}
	removal_held = false;
	removal_now = 'running';

	// The hold set while the engine runs, and the hook's update first
	// (before the removal's own publication): it is a removal's publication.
	// The engine is stopped while the guest is still guarded (the table procd
	// was set under holds its claim), and the claim stays, the guest cut off,
	// until the removal has asked for the engine's teardown; its publication
	// then releases it and deletes the table. No moment where the guest is
	// unguarded and the engine runs.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.publish('update');
	ok('before the removal: the engine runs and the guest is guarded', procd.pv_main != null && pub('br-guest', 'pv_main'),
		[ procd, kernel ]);
	removal_held = true;
	svc_calls = [];
	r = PUB.publish('update');
	ok('the removal held, the hook\'s update first: the engine is stopped while the guest is guarded',
		r.mode == 'uninstall' && procd.pv_main == null && kernel_at_set != null && has(kernel_at_set, '"br-guest"'),
		[ r, svc_calls, kernel_at_set ]);
	ok('and the guest stays guarded, forwarding nowhere, until the removal asks for the teardown',
		r.ok && guarded(kernel, 'br-guest') && !has(kernel, '"br-guest" . "pv_main"'), [ r, kernel ]);
	put_intent('pv_main', { run: false, teardown: 'delete' });
	r = PUB.publish('uninstall');
	ok('the removal\'s publication then releases it and deletes the table', r.ok && kernel == null, [ r, kernel ]);
	r = PUB.publish('update');
	ok('and a hook\'s update after it changes nothing: nothing claimed, no engine',
		r.ok && kernel == null && procd.pv_main == null && !pubstate().published, [ r, kernel ]);
	// The removal has ended well and its process is gone, the package's
	// files still there: an interface event's update and a boot load
	// nothing, every time.
	removal_now = 'ended';
	for (let m in [ 'update', 'boot', 'update' ]) {
		r = PUB.publish(m);
		ok('after a removal that ended well, a publication asked as ' + m + ' loads no table and starts no engine',
			r.ok && r.mode == 'uninstall' && kernel == null && procd.pv_main == null && !pubstate().published,
			[ r, kernel, procd ]);
	}
	removal_now = 'running';

	// No activation is committed during the removal.
	reset();
	removal_held = false;
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	let ps0 = pubstate();
	removal_held = true;
	r = PUB.commit_activation('main', ps0.instances.main.last_safe_claims, 'pv_main', ps0.epoch);
	ok('an activation asked for during the removal is refused, and commits nothing',
		r.ok === false && index(r.why, 'removed') >= 0 && pubstate().instances.main.activated_epoch == null, [ r, pubstate() ]);
	removal_held = false;

	// The mark lifted (the service started, the package kept) between a
	// look at whether it is there and one at where its removal is: the
	// publication reads the mark once, and is not the removal's.
	reset();
	removal_held = false;
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.publish('update');
	let real_uninstalling = PUB.io.uninstalling;
	PUB.io.uninstalling = () => true;
	r = PUB.publish('update');
	PUB.io.uninstalling = real_uninstalling;
	ok('the mark gone by the time its removal is looked at: an update as any other, the engine kept, the guest on it',
		r.ok && r.mode == 'update' && procd.pv_main != null && has(kernel, '"br-guest" . "pv_main"'), [ r, procd ]);

	// A removal that failed (its process gone, the hold left): pending, not
	// running. The hook's update then holds: the engine is stopped, the
	// guest stays guarded and its DNS refused at the router, and nothing is
	// released while the instance is configured.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.publish('update');
	ok('pending removal: before it the engine runs', procd.pv_main != null && pub('br-guest', 'pv_main'), procd);
	removal_held = true;
	removal_now = 'pending';
	r = PUB.publish('update');
	let dns_guard = (k) => has(k, 'set protect_dns_devs {\n\t\ttype ifname\n\t\telements = { "br-guest" }');
	ok('pending removal, the hook\'s update: held, not the removal\'s: the engine stopped, the guest guarded',
		r.ok && r.mode == 'update' && procd.pv_main == null && pub('br-guest', 'pv_main') &&
		!has(kernel, '"br-guest" . "pv_main"'), [ r, procd, kernel ]);
	ok('pending removal: the guest\'s DNS stays guarded at the router', dns_guard(kernel), kernel);
	r = PUB.publish('update');
	ok('pending removal: a second update keeps it so, no engine admitted', r.ok && procd.pv_main == null &&
		pub('br-guest', 'pv_main'), [ r, procd ]);
	// A reboot in that state: tmpfs empty, the boot publication holds the
	// configured networks guarded, DNS included, and starts nothing.
	reset();
	r = PUB.publish('boot');
	ok('pending removal, after a reboot: the boot publication guards the guest and starts no engine',
		r.ok && r.mode == 'boot' && guarded(kernel, 'br-guest') && procd.pv_main == null, [ r, kernel, procd ]);
	ok('pending removal, after a reboot: the guest\'s DNS is refused at the router (guarded, no resolver yet)',
		dns_guard(kernel), kernel);
	// The removal retried: its process runs; its own publication releases.
	removal_now = 'running';
	put_intent('pv_main', { run: false, teardown: 'delete' });
	r = PUB.publish('uninstall');
	ok('the removal retried: its publication releases and deletes the table', r.ok && kernel == null, [ r, kernel ]);
	removal_held = false;
}

// ── a cold boot, before netifd ───────────────────────────────────────────
// At S19 netifd has not answered and the bridges may not exist; tmpfs holds
// no pubstate. The committed claims are protected from the configuration
// alone, fail-closed: the claimed devices are cut off, the engine uid
// confined, and the next publication with netifd's answer admits them in
// full.
{
	reset();
	config({ main: MAIN });
	let saved = dump;
	dump = null;
	let r = PUB.publish('boot');
	ok('cold boot without netifd: the committed guest is cut off', r.ok && has(kernel, '"br-guest"') &&
		!has(kernel, 'protect_pairs') && has(kernel, 'reject with icmpx type admin-prohibited'), r);
	ok('and no network of it is known: every refusal is dropped, none answered',
		has(kernel, 'set protect_own4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t}') &&
		has(kernel, 'set protect_own6 {\n\t\ttype ifname . ipv6_addr\n\t\tflags interval\n\t}'), kernel);
	ok('and the engine uid is confined', has(kernel, 'meta skuid 427 jump engine_egress'), kernel);
	ok('and the publication says it is the boot form', r.loaded == 'boot', r);
	ok('and nft\'s complaint about the table not loaded yet is not passed on: its reads are quiet',
		length(filter(calls, (c) => c[0] == 'list')) >= 1 && length(filter(calls, (c) => c[0] == 'list')) ==
		length(filter(quiet_reads, (q) => index(q, 'list ') == 0)), [ calls, quiet_reads ]);
	// The activation's look for the epoch's counter in the kernel is a
	// quiet read too: a counter not there yet is an answer, not an error.
	dump = saved;
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	let ps0 = pubstate();
	calls = [];
	quiet_reads = [];
	PUB.commit_activation('main', ps0.instances.main.last_safe_claims, 'pv_main', ps0.epoch);
	let counter_reads = filter(calls, (c) => c[0] == 'list' && c[1] == 'counter');
	ok('the activation\'s read of the epoch counter is quiet', length(counter_reads) >= 1 &&
		length(counter_reads) == length(filter(quiet_reads, (q) => index(q, 'list counter ') == 0)), [ calls, quiet_reads ]);
	// A quiet run discards what the command says on its standard error,
	// as the boot step's `ip` and the publisher's `nft` are run.
	let qf = STATE + '/quiet-probe.uc';
	writefile(qf, "let C = require('burrow.common');\n" +
		"let r = C.run_quiet([ 'sh', '-c', 'echo complaint-q >&2; echo out; exit 3' ]);\n" +
		"let i = C.run_ip_quiet([ 'route', 'show', 'table', '4242424' ]);\n" +
		"print(r.code, ' ', trim(r.stdout), ' ', i.code != 0, '\\n');\n");
	let qp = popen((getenv('UCODE') || 'ucode') + ' ' + (getenv('PVT_UCODE_L') || '') + ' -- ' + qf + ' 2>&1', 'r');
	let qout = qp ? trim(qp.read('all') || '') : '';
	if (qp)
		qp.close();
	unlink(qf);
	ok('a quiet run: its standard error discarded, its output and its status kept',
		qout == '3 out true', qout);
	dump = null;
	config({ main: { ...MAIN, source_network: [ 'guest', 'wan' ] } });
	reset();
	r = PUB.publish('boot');
	ok('cold boot without netifd: a WAN network is never cut off', has(kernel, '"br-guest"') && !has(kernel, '"eth1"'),
		kernel);
	dump = saved;
	r = PUB.publish('update');
	ok('once netifd answers, the next publication admits the claims in full', r.loaded == 'full' &&
		pub('br-guest', 'pv_main'), r);
	reset();
	config({ wgonly: WG });
	dump = null;
	PUB.publish('boot');
	dump = saved;
	ok('cold boot of a WireGuard-only router: still no nft command', length(calls) == 0, calls);
}

// ── a claimed device that has become a way out ───────────────────────────
// A refused claim keeps its last safe binding until the kernel routes the
// router's own way out through the claimed device's stack, for a public IPv4
// or IPv6 destination. The fake `ip` answers `route get` from
// route<4|6>-self.json (the router's own) and route<4|6>-<iif>-<from>.json
// (traffic arriving on iif from that source, which must never be asked); no
// file is a lookup that fails.
function kroute(fam, key, answer) {
	let f = BIN + '/route' + fam + '-' + key + '.json';
	if (answer == null)
		unlink(f);
	else
		writefile(f, sprintf('%J', [ answer ]));
}
function kclear() {
	for (let f in (require('fs').glob(BIN + '/route*.json') || []))
		unlink(f);
}
const LAN_UP = { interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan',
	'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ],
	'ipv6-prefix-assignment': [ { address: '2001:db8:1::', mask: 64,
		'local-address': { address: '2001:db8:1::1', mask: 64 } } ] };
// A claim published, then refused (the guest turned into a DHCP WAN on its
// own bridge), with the kernel's routes as `routes` says: [ fam, key, answer ].
function withdrawn_with(routes, extra_dump) {
	kclear();
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({ main: MAIN }, network({ guest: { '.type': 'interface', proto: 'dhcp', device: 'br-guest' } }));
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'guest' ];
	for (let x in routes)
		kroute(x[0], x[1], x[2]);
	let saved = dump;
	dump = { interface: [ ...saved.interface, LAN_UP, ...(extra_dump || []) ] };
	let r = PUB.publish('update');
	dump = saved;
	kclear();
	return { r: r, gone: !has(kernel, '"br-guest"') };
}
{
	const WAN4 = [ '4', 'self', { dst: '1.1.1.1', gateway: '203.0.113.1', dev: 'eth1' } ];
	const WAN6 = [ '6', 'self', { dst: '2606:4700:4700::1111', gateway: 'fe80::1', dev: 'eth1' } ];
	for (let c in [
		[ 'the router\'s own lookup comes out through the guest\'s bridge', true,
			[ [ '4', 'self', { dst: '1.1.1.1', gateway: '192.168.3.254', dev: 'br-guest' } ], WAN6 ] ],
		[ 'the router\'s own lookup comes out through a port of the guest\'s bridge', true,
			[ [ '4', 'self', { dst: '1.1.1.1', gateway: '192.168.3.254', dev: 'lan1' } ], WAN6 ] ],
		[ 'the router\'s own lookup comes out through the WAN', false, [ WAN4, WAN6 ] ],
		[ 'only the LAN\'s traffic comes out through the guest\'s bridge, the router\'s through the WAN', false,
			[ WAN4, WAN6, [ '4', 'br-lan-192.168.1.2', { dst: '1.1.1.1', from: '192.168.1.2', iif: 'br-lan',
				gateway: '192.168.3.254', dev: 'br-guest' } ] ] ],
		[ 'only the LAN\'s IPv6 traffic comes out through the guest\'s bridge', false,
			[ WAN4, WAN6, [ '6', 'br-lan-2001:db8:1::2', { dst: '2606:4700:4700::1111', from: '2001:db8:1::2',
				iif: 'br-lan', gateway: 'fe80::1', dev: 'br-guest' } ] ] ],
		[ 'only the router\'s own IPv6 lookup comes out through the guest\'s bridge', true,
			[ WAN4, [ '6', 'self', { dst: '2606:4700:4700::1111', gateway: 'fe80::1', dev: 'br-guest' } ] ] ],
		[ 'every lookup fails', false, [] ],
		[ 'the lookup is a prohibit', false,
			[ [ '4', 'self', { type: 'prohibit', dst: '1.1.1.1', dev: 'br-guest' } ], WAN6 ] ],
		[ 'the lookup is an unreachable', false,
			[ [ '4', 'self', { type: 'unreachable', dst: '1.1.1.1', dev: 'br-guest' } ], WAN6 ] ],
		[ 'the lookup is a blackhole', false,
			[ [ '4', 'self', { type: 'blackhole', dst: '1.1.1.1', dev: 'br-guest' } ], WAN6 ] ],
		[ 'the lookup names no device', false, [ [ '4', 'self', { dst: '1.1.1.1', gateway: '192.168.3.254' } ], WAN6 ] ],
		[ 'only the LAN\'s traffic from the router\'s own address comes out through the guest\'s bridge', false,
			[ WAN4, WAN6, [ '4', 'br-lan-192.168.1.1', { dst: '1.1.1.1', iif: 'br-lan', dev: 'br-guest' } ] ] ]
	]) {
		unlink(BIN + '/route-get.log');
		let x = withdrawn_with(c[2]);
		ok(c[0] + ': the claim is ' + (c[1] ? 'withdrawn' : 'kept'), x.gone == c[1], x.r);
		let asked = readfile(BIN + '/route-get.log') || '';
		ok(c[0] + ': only the router\'s own lookups are made', index(asked, ' iif ') < 0 && index(asked, ' from ') < 0,
			asked);
	}
	// A guest built on a VLAN: a lookup through the VLAN comes out of the
	// guest's stack.
	dev('lan1.7', { link: 'lan1', linkinfo: { info_kind: 'vlan' } });
	ports('br-guest', [ 'lan1.7' ]);
	let x = withdrawn_with([ [ '4', 'self', { dst: '1.1.1.1', dev: 'lan1.7' } ], WAN6 ]);
	ok('the router\'s own lookup comes out through the VLAN the guest\'s bridge is built on: the claim is withdrawn',
		x.gone, x.r);
	ports('br-guest', [ 'lan1' ]);
	unlink(BIN + '/link-lan1.7.json');
	kroute('4', 'self', { dst: '1.1.1.1', dev: 'br-guest' });
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	config({ main: MAIN }, network({ guest: { '.type': 'interface', proto: 'dhcp', device: 'br-guest' } }));
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'guest' ];
	let r = PUB.publish('update');
	kclear();
	ok('a guest turned into the way out: its claim is dropped at once, and the table is published again',
		!has(kernel, '"br-guest"') && length(pubstate().instances.main.last_safe_claims || []) == 0 &&
		(r.loaded == 'deleted' || r.loaded == 'full'), r);
}
{
	// Nothing from the configuration withdraws: each of these refuses the
	// claim now, and with the kernel still routing out through the WAN the
	// last safe claim stays.
	kroute('4', 'self', { dst: '1.1.1.1', dev: 'eth1' });
	kroute('6', 'self', { dst: '2606:4700:4700::1111', dev: 'eth1' });
	for (let c in [
		[ 'a guest network turned into a DHCP WAN on the same bridge, in the WAN zone',
			{ guest: { '.type': 'interface', proto: 'dhcp', device: 'br-guest' } }, null, true ],
		[ 'a gateway on the guest itself', { guest: { '.type': 'interface', proto: 'static', device: 'br-guest',
			gateway: '192.168.3.254' } }, null ],
		[ 'a unicast default of the guest in main', { gr: { '.type': 'route', interface: 'guest', target: '0.0.0.0/0',
			gateway: '192.168.3.254' } }, null ],
		[ 'a unicast default of the guest in table 1234 that an inverted rule selects for everyone else',
			{ gr: { '.type': 'route', interface: 'guest', target: '0.0.0.0/0', gateway: '192.168.3.254', table: '1234' },
			  rl: { '.type': 'rule', in: 'guest', invert: '1', lookup: '1234', priority: '100' } }, null ],
		[ 'a live IPv6 default of the guest in table 1234 that an IPv6 rule selects', { rl: { '.type': 'rule6', in: 'lan',
			lookup: '1234', priority: '100' } }, { interface: 'guest', up: true, proto: 'static', l3_device: 'br-guest',
			device: 'br-guest', route: [ { target: '::', mask: 0, nexthop: 'fe80::1', table: 1234, source: '::/0' } ] } ],
		[ 'a static IPv6 uplink on the guest\'s bridge (an inline IPv6 gateway)',
			{ uplink6: { '.type': 'interface', proto: 'static', device: 'br-guest', ip6addr: '2001:db8:5::5/64',
				ip6gw: '2001:db8:5::1' } }, null ],
		[ 'a default of the guest in the kernel\'s default table', { gr: { '.type': 'route', interface: 'guest',
			target: '0.0.0.0/0', gateway: '192.168.3.254', table: 'default' } }, null ],
		[ 'a default of the guest in a table named nowhere, looked up by that name', { gr: { '.type': 'route',
			interface: 'guest', target: '0.0.0.0/0', gateway: '192.168.3.254', table: 'nowhere_policy' },
			rl: { '.type': 'rule', in: 'lan', lookup: 'nowhere_policy', priority: '100' } }, null ],
		[ 'a static alias on the guest\'s bridge that is not brought up, with a default of its own',
			{ standby: { '.type': 'interface', proto: 'static', device: 'br-guest', auto: '0', ipaddr: '192.168.3.9/24',
				gateway: '192.168.3.254' } }, { interface: 'standby', up: false, proto: 'static', device: 'br-guest' } ],
		[ 'a default of the guest in main with a metric that loses to the WAN\'s', { gr: { '.type': 'route',
			interface: 'guest', target: '0.0.0.0/0', gateway: '192.168.3.254', metric: '999' } }, null ],
		[ 'a blackhole default of the guest in table 1234', { bh: { '.type': 'route', interface: 'guest',
			target: '0.0.0.0/0', type: 'blackhole', table: '1234' } }, null ],
		[ 'a live blackhole default of the guest in table 1234', null, { interface: 'guest', up: true, proto: 'static',
			l3_device: 'br-guest', device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '0.0.0.0', type: 6, table: 1234 } ] } ],
		[ 'a live unicast default of the guest in table 1234 that nothing selects', null, { interface: 'guest', up: true,
			proto: 'static', l3_device: 'br-guest', device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254', table: 1234 } ] } ],
		[ 'a unicast default in table 1234 behind a disabled rule', { gr: { '.type': 'route', interface: 'guest',
			target: '0.0.0.0/0', gateway: '192.168.3.254', table: '1234' }, rl: { '.type': 'rule', in: 'lan',
			lookup: '1234', priority: '100', disabled: '1' } }, null ],
		[ 'a prefix-only DHCPv6 alias on the guest', { g6: { '.type': 'interface', proto: 'dhcpv6', device: '@guest',
			defaultroute: '0', peerdns: '0', reqaddress: 'none', reqprefix: 'auto' } }, null ],
		[ 'a configured network of an unknown protocol on the guest\'s bridge', { mystery: { '.type': 'interface',
			proto: 'frobnicate', device: 'br-guest' } }, null ],
		[ 'a netifd interface of an unknown protocol on the guest\'s bridge', null, { interface: 'dyn', up: true,
			proto: 'frobnicate', l3_device: 'br-guest', device: 'br-guest' } ],
		[ 'a disabled saved default route of the guest', { gr: { '.type': 'route', interface: 'guest',
			target: '0.0.0.0/0', gateway: '192.168.3.254', disabled: '1' } }, null ],
		[ 'a unicast default of the guest in table 1234 behind a rule after main', { gr: { '.type': 'route',
			interface: 'guest', target: '0.0.0.0/0', gateway: '192.168.3.254', table: '1234' }, rl: { '.type': 'rule',
			in: 'lan', lookup: '1234', priority: '40000' } }, null ],
		[ 'a unicast default of the guest in table 1234 behind a rule on a mark', { gr: { '.type': 'route',
			interface: 'guest', target: '0.0.0.0/0', gateway: '192.168.3.254', table: '1234' }, rl: { '.type': 'rule',
			mark: '0x100/0xff00', lookup: '1234', priority: '100' } }, null ]
	]) {
		reset();
		config({ main: MAIN });
		PUB.publish('update');
		config({ main: MAIN }, network(c[1]));
		if (c[3])
			global.MOCK_UCI.firewall.zw.network = [ 'wan', 'guest' ];
		if (c[1] && c[1].g6)
			global.MOCK_UCI.firewall.zl.network = [ 'lan', 'guest', 'kids', 'iot', 'g6' ];
		let saved = dump;
		dump = { interface: [ ...saved.interface, LAN_UP, ...(c[2] ? [ c[2] ] : []) ] };
		let r = PUB.publish('update');
		dump = saved;
		ok(c[0] + ', the kernel routing out through the WAN: the guest\'s claim is kept',
			has(kernel, '"br-guest"') && r.loaded != 'deleted', r);
	}
	kclear();
	// The same bridge, still LAN-side, but its stack cannot be walked now:
	// not knowing keeps the claim.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	unlink(BIN + '/link-lan1.json');
	PUB.publish('update');
	ok('a claim whose stack cannot be read for now: kept', has(kernel, '"br-guest"'), kernel);
	dev('lan1', { link: 'eth0', linkinfo: { info_kind: 'dsa' } });
}

// A claim kept against a policy that sends only the household's traffic
// through the guest says why it is refused, for status to show.
{
	let x = withdrawn_with([ [ '4', 'self', { dst: '1.1.1.1', dev: 'eth1' } ],
		[ '4', 'br-lan-192.168.1.2', { dst: '1.1.1.1', iif: 'br-lan', dev: 'br-guest' } ] ]);
	let ref = pubstate().instances.main.claim_refused || [];
	ok('a claim kept while refused records why it is refused', !x.gone && length(ref) == 1 && ref[0].net == 'guest' &&
		type(ref[0].why) == 'string' && ref[0].why != '', ref);
}

// ── a network handed from one instance to another ────────────────────────
// One commit disables or deletes the instance that protects the guest and
// enables another that claims it. Whichever of the two is visited first,
// the guest is never left with neither guard: released in full, the old
// one stops blocking at once and the new one takes the guest in the same
// publication; still draining (its engine not gone), the old one keeps the
// guest, the new one is refused saying why, and the first publication after
// the old one drains hands it over.
for (let order in [ [ 'main', 'two' ], [ 'two', 'main' ] ]) {
	let A = order[0], B = order[1];
	let what = ' (' + A + ' hands over to ' + B + ')';
	let from_a = { '.type': 'instance', interface: 'pv_main', enabled: '1', source_network: [ 'guest' ],
		routing_table: 'pv_main' };
	let to_b = { '.type': 'instance', interface: 'pv_two', enabled: '1', source_network: [ 'guest' ],
		routing_table: 'pv_two' };
	let start = function() {
		kclear();
		reset();
		config({ [A]: from_a });
		PUB.publish('update');
	};
	start();
	ok('the guest protected by the first instance' + what, pub('br-guest', 'pv_main'), kernel);
	for (let c in [ [ 'disabled', { [A]: { ...from_a, enabled: '0' }, [B]: to_b } ],
	                [ 'deleted', { [B]: to_b } ] ]) {
		start();
		config(c[1]);
		let r = PUB.publish('update');
		ok('the first instance ' + c[0] + ' and released in full: the second takes the guest in the same ' +
			'publication' + what, pub('br-guest', 'pv_two') && !pub_tun('pv_main'), r);
		ok('and nothing of it is refused' + what, !length(pubstate().instances[B].claim_refused || []),
			pubstate().instances[B]);
		start();
		writefile(STATE + '/tunnels.json', sprintf('%J', { pv_main: { iface: 'pv_main', kind: 'process',
			state: 'active' } }));
		config(c[1]);
		r = PUB.publish('update');
		let ref = pubstate().instances[B].claim_refused || [];
		ok('the first instance ' + c[0] + ' but still draining: it keeps guarding the guest' + what,
			pub('br-guest', 'pv_main') && !pub_tun('pv_two'), r);
		ok('and the second is refused, saying by whom' + what, length(ref) == 1 &&
			index(ref[0].why, 'claimed by instance ' + A) >= 0, ref);
		unlink(STATE + '/tunnels.json');
		r = PUB.publish('update');
		ok('once it has drained, the next publication hands the guest over' + what,
			pub('br-guest', 'pv_two') && !pub_tun('pv_main'), r);
	}
	// The guest moved from one enabled instance's networks to another's.
	start();
	config({ [A]: { ...from_a, source_network: [ 'kids' ] }, [B]: to_b });
	let r = PUB.publish('update');
	ok('the guest moved from one enabled instance\'s networks to another\'s: taken in the same publication' + what,
		pub('br-guest', 'pv_two') && pub('br-kids', 'pv_main') &&
		!pub('br-guest', 'pv_main'), r);
}
kclear();
reset();

// ── one invariant over the whole publication ─────────────────────────────
// A (network, device) binding guarded when a publication starts is guarded
// when it ends, unless
//   (a) the router's own lookup goes out through the device,
//   (b) netifd shows the network up on another device,
//   (c) no enabled instance lists the network,
//   (d) a draining instance still holds it (then it is guarded anyway),
//   (e) the network is deleted and netifd answers without it.
// Each row is a start state and its transitions; after every publication
// each binding of the state before it is checked: guarded, or which of
// (a)-(c) or (e) holds, computed here from the inputs, and that it is the one the
// row expects. Every row runs with the instances named in both orders.
{
	dev('br-new', { linkinfo: { info_kind: 'bridge' } });
	ports('br-new', [ 'lan4' ]);
	const TUNS = { pv_three: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow' },
		pv_alt: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow' } };
	let inst = (iface, nets, extra) => ({ '.type': 'instance', interface: iface, enabled: '1', source_network: nets,
		routing_table: iface, ...(extra || {}) });
	const A1 = { A: inst('pv_main', [ 'guest' ]) };
	const MOVE = { guest_dev: 'br-new', live: 'br-guest' };
	const OFF = { enabled: '0' };
	// [ label, [ step... ] ]; a step: cfg (letters to settings), guest_dev,
	// live (the device netifd shows the guest up on, or null), own (tunnel
	// interfaces still owned: draining), way_out (the device the router's
	// own lookup goes through), want (device -> 'guarded', 'a', 'b' or 'c'),
	// by (device -> the tunnel that must guard it).
	const ROWS = [
		[ 'one instance disabled', [ { cfg: A1 }, { cfg: { A: inst('pv_main', [ 'guest' ], OFF) },
			want: { 'br-guest': 'c' } } ] ],
		[ 'one instance deleted', [ { cfg: A1 }, { cfg: {}, want: { 'br-guest': 'c' } } ] ],
		[ 'disabled, another enabled for the network', [ { cfg: A1 },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) },
			  want: { 'br-guest': 'guarded' }, by: { 'br-guest': 'pv_two' } } ] ],
		[ 'deleted, another enabled for the network', [ { cfg: A1 },
			{ cfg: { B: inst('pv_two', [ 'guest' ]) }, want: { 'br-guest': 'guarded' }, by: { 'br-guest': 'pv_two' } } ] ],
		[ 'disabled but draining, another enabled for the network', [ { cfg: A1 },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) }, own: [ 'pv_main' ],
			  want: { 'br-guest': 'guarded' }, by: { 'br-guest': 'pv_main' } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) },
			  want: { 'br-guest': 'guarded' }, by: { 'br-guest': 'pv_two' } } ] ],
		[ 'draining, then drained with nobody listing the network', [ { cfg: A1 },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF) }, own: [ 'pv_main' ], want: { 'br-guest': 'guarded' } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF) }, want: { 'br-guest': 'c' } } ] ],
		[ 'the network moved from one enabled instance\'s list to another\'s', [
			{ cfg: { A: inst('pv_main', [ 'guest' ]), B: inst('pv_two', [ 'kids' ]) } },
			{ cfg: { A: inst('pv_main', [ 'kids' ]), B: inst('pv_two', [ 'guest' ]) },
			  want: { 'br-guest': 'guarded', 'br-kids': 'guarded' }, by: { 'br-guest': 'pv_two', 'br-kids': 'pv_main' } } ] ],
		[ 'the network removed from the only list', [
			{ cfg: { A: inst('pv_main', [ 'guest' ]), B: inst('pv_two', [ 'kids' ]) } },
			{ cfg: { A: inst('pv_main', []), B: inst('pv_two', [ 'kids' ]) },
			  want: { 'br-guest': 'c', 'br-kids': 'guarded' } } ] ],
		[ 'the tunnel interface renamed', [ { cfg: A1 }, { cfg: { A: inst('pv_alt', [ 'guest' ]) },
			want: { 'br-guest': 'guarded' }, by: { 'br-guest': 'pv_alt' } } ] ],
		[ 'the guest turned into the router\'s way out', [ { cfg: A1 },
			{ cfg: A1, gateway: true, way_out: 'br-guest', want: { 'br-guest': 'a' } } ] ],
		[ 'a gateway on the guest, the router still going out through the WAN', [ { cfg: A1 },
			{ cfg: A1, gateway: true, want: { 'br-guest': 'guarded' } } ] ],
		[ 'a move pending, then applied', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, ...MOVE, want: { 'br-guest': 'guarded' } },
			{ cfg: A1, guest_dev: 'br-new', live: 'br-new', want: { 'br-guest': 'b', 'br-new': 'guarded' } } ] ],
		[ 'a move pending, then the network handed to another instance, then applied', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, ...MOVE, want: { 'br-guest': 'guarded' } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) }, ...MOVE,
			  want: { 'br-guest': 'guarded', 'br-new': 'guarded' }, by: { 'br-guest': 'pv_two', 'br-new': 'pv_two' } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) }, guest_dev: 'br-new',
			  live: 'br-new', want: { 'br-guest': 'b', 'br-new': 'guarded' }, by: { 'br-new': 'pv_two' } } ] ],
		[ 'a move pending, then the owner deleted and another enabled', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, ...MOVE, want: { 'br-guest': 'guarded' } },
			{ cfg: { B: inst('pv_two', [ 'guest' ]) }, ...MOVE, want: { 'br-guest': 'guarded', 'br-new': 'guarded' },
			  by: { 'br-guest': 'pv_two', 'br-new': 'pv_two' } } ] ],
		[ 'a move pending, then the owner disabled but draining and another enabled', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, ...MOVE, want: { 'br-guest': 'guarded' } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) }, ...MOVE, own: [ 'pv_main' ],
			  want: { 'br-guest': 'guarded', 'br-new': 'guarded' }, by: { 'br-guest': 'pv_main', 'br-new': 'pv_main' } } ] ],
		[ 'a move pending, then the network removed from every list', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, ...MOVE, want: { 'br-guest': 'guarded' } },
			{ cfg: { A: inst('pv_main', []) }, ...MOVE, want: { 'br-guest': 'c', 'br-new': 'c' } } ] ],
		[ 'a move pending, then the old device the router\'s way out', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, ...MOVE, want: { 'br-guest': 'guarded' } },
			{ cfg: A1, ...MOVE, way_out: 'br-guest', want: { 'br-guest': 'a', 'br-new': 'guarded' } } ] ],
		[ 'the network deleted and the deletion applied', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, gone: true, want: { 'br-guest': 'e' } } ] ],
		[ 'the network deleted, netifd still showing it up', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, gone: true, live: 'br-guest', want: { 'br-guest': 'guarded' } },
			{ cfg: A1, gone: true, want: { 'br-guest': 'e' } } ] ],
		[ 'the network deleted, netifd still has it but down', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, gone: true, down: 'br-guest', want: { 'br-guest': 'guarded' } } ] ],
		[ 'the network deleted, netifd not answering', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, gone: true, nodump: true, want: { 'br-guest': 'guarded' } } ] ],
		[ 'the network deleted and applied, another instance listing it too', [ { cfg: A1, live: 'br-guest' },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'guest' ]) }, gone: true,
			  want: { 'br-guest': 'e' } } ] ],
		[ 'the network\'s device gone from the system, the network still configured', [ { cfg: A1, live: 'br-guest' },
			{ cfg: A1, nodev: true, live: 'br-guest', want: { 'br-guest': 'guarded' } } ] ],
		[ 'two instances listing the network of a disabled owner: the previous owner keeps it', [
			{ cfg: { A: inst('pv_main', [ 'guest' ]) } },
			{ cfg: { A: inst('pv_main', [ 'guest' ]), B: inst('pv_two', [ 'guest' ]) },
			  want: { 'br-guest': 'guarded' }, by: { 'br-guest': 'pv_main' } } ] ],
		[ 'two instances listing the network of a released owner: the first of them by name keeps it', [
			{ cfg: { A: inst('pv_main', [ 'guest' ]), B: inst('pv_two', [ 'kids' ]), C: inst('pv_three', [ 'iot' ]) } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'kids', 'guest' ]),
				C: inst('pv_three', [ 'iot', 'guest' ]) },
			  want: { 'br-guest': 'guarded', 'br-kids': 'guarded', 'br-iot': 'guarded' }, first: { 'br-guest': [ 'B', 'C' ] } } ] ],
		[ 'three instances, one disabled and its network taken by the third', [
			{ cfg: { A: inst('pv_main', [ 'guest' ]), B: inst('pv_two', [ 'kids' ]), C: inst('pv_three', [ 'iot' ]) } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'kids' ]),
				C: inst('pv_three', [ 'iot', 'guest' ]) },
			  want: { 'br-guest': 'guarded', 'br-kids': 'guarded', 'br-iot': 'guarded' },
			  by: { 'br-guest': 'pv_three', 'br-kids': 'pv_two', 'br-iot': 'pv_three' } } ] ],
		[ 'three instances, two listing the network of a disabled one', [
			{ cfg: { A: inst('pv_main', [ 'guest' ]), B: inst('pv_two', [ 'kids' ]), C: inst('pv_three', [ 'iot' ]) } },
			{ cfg: { A: inst('pv_main', [ 'guest' ], OFF), B: inst('pv_two', [ 'kids', 'guest' ]),
				C: inst('pv_three', [ 'iot', 'guest' ]) },
			  want: { 'br-guest': 'guarded', 'br-kids': 'guarded', 'br-iot': 'guarded' } } ] ]
	];
	let saved = dump;
	for (let order in [ [ 'main', 'two', 'zed' ], [ 'zed', 'two', 'main' ] ]) {
		let name = { A: order[0], B: order[1], C: order[2] };
		for (let row in ROWS) {
			kclear();
			reset();
			unlink(STATE + '/tunnels.json');
			for (let i = 0; i < length(row[1]); i++) {
				let st = row[1][i];
				let bur = {};
				for (let k, v in st.cfg)
					bur[name[k]] = v;
				let g = { '.type': 'interface', proto: 'static', device: st.guest_dev || 'br-guest' };
				if (st.gateway)
					g.gateway = '192.168.3.254';
				config(bur, network({ guest: st.gone ? null : g, ...TUNS }));
				if (st.nodev)
					unlink(BIN + '/link-br-guest.json');
				else
					dev('br-guest', { linkinfo: { info_kind: 'bridge' } });
				let own = {};
				for (let t in (st.own || []))
					own[t] = { iface: t, kind: 'process', state: 'active' };
				if (length(st.own || []))
					writefile(STATE + '/tunnels.json', sprintf('%J', own));
				else
					unlink(STATE + '/tunnels.json');
				kclear();
				if (st.way_out)
					kroute('4', 'self', { dst: '1.1.1.1', dev: st.way_out });
				dump = st.nodump ? null : { interface: [ ...saved.interface,
					...(st.live ? [ { interface: 'guest', up: true, proto: 'static', l3_device: st.live,
						device: st.live } ] : []),
					...(st.down ? [ { interface: 'guest', up: false, proto: 'static', device: st.down } ] : []) ] };
				let before = [];
				for (let o, oi in ((pubstate() || {}).instances || {}))
					for (let c in (oi.last_safe_claims || []))
						push(before, c);
				let r = PUB.publish('update');
				if (!st.want)
					continue;
				let label = row[0] + ', step ' + i + ' (' + join('/', order) + ')';
				for (let c in before) {
					let is_guarded = guarded(kernel, c.dev);
					let listed = false;
					for (let k, v in st.cfg)
						if (v.enabled != '0' && index(v.source_network, c.net) >= 0)
							listed = true;
					let excuse = !listed ? 'c'
						: (c.net == 'guest' && st.gone && !st.nodump && st.live == null && st.down == null) ? 'e'
						: (st.way_out == c.dev) ? 'a'
						: (c.net == 'guest' && st.live != null && st.live != c.dev) ? 'b' : null;
					let status = is_guarded ? 'guarded' : excuse;
					ok(label + ': ' + c.net + ' on ' + c.dev + ' is ' + (st.want[c.dev] || '?') +
						(is_guarded ? '' : ' (excused by (' + excuse + '))'),
						(is_guarded || excuse != null) && status == st.want[c.dev], { status: status, r: r, kernel: kernel });
				}
				for (let d, t in (st.by || {}))
					ok(label + ': ' + d + ' is guarded by ' + t, pub(d, t), kernel);
				for (let d, letters in (st.first || {})) {
					let n0 = sort(map(letters, (l) => name[l]))[0];
					let t = st.cfg[filter(letters, (l) => name[l] == n0)[0]].interface;
					ok(label + ': ' + d + ' is guarded by the first by name (' + n0 + ', ' + t + ')',
						pub(d, t), kernel);
				}
			}
		}
	}
	kclear();
	unlink(STATE + '/tunnels.json');
	dump = saved;
	dev('br-guest', { linkinfo: { info_kind: 'bridge' } });
	unlink(BIN + '/link-br-new.json');
	unlink(BIN + '/members-br-new.json');
	reset();
}

// Two enabled instances listing one network are both refused it: neither
// is given the network, so which of them keeps an old binding is never a
// question of admission.
{
	kclear();
	reset();
	config({ main: MAIN, two: { ...TWO, source_network: [ 'guest' ] } });
	PUB.publish('update');
	let ps = pubstate();
	ok('two enabled instances listing one network: neither is admitted to it', !has(kernel, '"br-guest"') &&
		length(ps.instances.main.claim_refused) == 1 && length(ps.instances.two.claim_refused) == 1, ps.instances);
	reset();
}

// ── a claimed network moved to another device ────────────────────────────
// The configuration names a new device before netifd has applied it: the
// network may still be up on the old one. Both stay protected until netifd
// shows the network up on the new device; then the old binding goes.
{
	dev('br-new', { linkinfo: { info_kind: 'bridge' } });
	ports('br-new', [ 'lan4' ]);
	const MOVED = network({ guest: { '.type': 'interface', proto: 'static', device: 'br-new' } });
	const ON = (d) => ({ interface: 'guest', up: true, proto: 'static', l3_device: d, device: d });
	let saved = dump;
	let start = function() {
		kclear();
		reset();
		config({ main: MAIN });
		dump = { interface: [ ...saved.interface, ON('br-guest') ] };
		PUB.publish('update');
		config({ main: MAIN }, MOVED);
	};
	start();
	let r = PUB.publish('update');
	ok('moved, netifd still showing the network on the old device: both devices are protected',
		has(kernel, '"br-guest"') && has(kernel, '"br-new"') && length(pubstate().instances.main.last_safe_claims) == 2,
		r);
	dump = { interface: [ ...saved.interface ] };
	r = PUB.publish('update');
	ok('moved, netifd not listing the network: both devices are protected', has(kernel, '"br-guest"') &&
		has(kernel, '"br-new"'), r);
	dump = { interface: [ ...saved.interface, { ...ON('br-new'), up: false } ] };
	r = PUB.publish('update');
	ok('moved, netifd showing the network down on the new device: both devices are protected',
		has(kernel, '"br-guest"') && has(kernel, '"br-new"'), r);
	dump = { interface: [ ...saved.interface, ON('br-new') ] };
	r = PUB.publish('update');
	ok('moved, netifd showing the network up on the new device: only the new one is protected',
		!has(kernel, '"br-guest"') && has(kernel, '"br-new"') &&
		length(pubstate().instances.main.last_safe_claims) == 1, r);
	r = PUB.publish('update');
	ok('and the old device does not come back', !has(kernel, '"br-guest"') && has(kernel, '"br-new"'), r);
	// Before netifd answers at all (a cold boot), both stay.
	start();
	dump = null;
	r = PUB.publish('boot');
	ok('moved, cold boot before netifd: both devices are protected', has(kernel, '"br-guest"') &&
		has(kernel, '"br-new"'), r);
	// The old device turned into the router's way out is dropped like any
	// refused claim; the new one stays.
	start();
	kroute('4', 'self', { dst: '1.1.1.1', gateway: '192.168.3.254', dev: 'br-guest' });
	r = PUB.publish('update');
	kclear();
	ok('moved, the old device now the router\'s way out: it is dropped, the new one kept',
		!has(kernel, '"br-guest"') && has(kernel, '"br-new"'), r);
	// Activation is of the mapping: it is reset when the move starts and
	// when it ends, and not on every publication while it is pending.
	start();
	let ps = pubstate();
	ps.instances.main.activated_epoch = ps.epoch;
	put_pubstate(ps);
	PUB.publish('update');
	ok('the move starts: the activation is reset', pubstate().instances.main.activated_epoch == null,
		pubstate().instances.main);
	ps = pubstate();
	ps.instances.main.activated_epoch = ps.epoch;
	put_pubstate(ps);
	PUB.publish('update');
	ok('the move pending, the mapping unchanged: the activation stays',
		type(pubstate().instances.main.activated_epoch) == 'int', pubstate().instances.main);
	dump = { interface: [ ...saved.interface, ON('br-new') ] };
	PUB.publish('update');
	ok('the move done, the old device gone from the mapping: the activation is reset',
		pubstate().instances.main.activated_epoch == null, pubstate().instances.main);
	dump = saved;
	unlink(BIN + '/link-br-new.json');
	unlink(BIN + '/members-br-new.json');
}

// ── the full mapping decides activation ──────────────────────────────────
{
	reset();
	config({ main: MAIN });
	const INTENT = ready_intent('pv_main');
	put_intent('pv_main', INTENT);
	PUB.publish('update');
	let ps = pubstate();
	ps.instances.main.activated_epoch = ps.epoch;
	put_pubstate(ps);
	PUB.publish('update');
	ok('activated: the engine is admitted', has(kernel, '185.199.0.10'), kernel);
	// The same source network, another tunnel.
	config({ main: { ...MAIN, interface: 'pv_two' } });
	put_intent('pv_two', ready_intent('pv_two'));
	PUB.publish('update');
	ok('a remap to another tunnel loses the activation: the engine is not admitted', !has(kernel, '185.199.0.10') &&
		pubstate().instances.main.activated_epoch == null, pubstate().instances.main);
	ok('and the claim is published with its new tunnel', pub('br-guest', 'pv_two'), kernel);
	// Disabled and remapped at once while the old engine is still owned
	// under the old interface: the old guards stay.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	writefile(STATE + '/tunnels.json', sprintf('%J', { pv_main: { iface: 'pv_main', kind: 'process', state: 'active' } }));
	config({ main: { ...MAIN, enabled: '0', interface: 'pv_two' } });
	PUB.publish('update');
	ok('disabled and remapped with the old engine still owned: the old guards stay', pub('br-guest', 'pv_main'),
		kernel);
	unlink(STATE + '/tunnels.json');
	PUB.publish('update');
	ok('and go once nothing of the old engine is owned', kernel == null, kernel);
}

// ── the engine drop count survives the table ─────────────────────────────
{
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	kernel = replace(kernel, 'counter burrow_engine_drops {\n\t}', 'counter burrow_engine_drops {\n\t\tpackets 10 bytes 600\n\t}');
	config({ main: MAIN, two: TWO });
	PUB.publish('update');
	ok('a table replaced: the drops counted in the old one are kept', pubstate().drops_total == 10, pubstate());
	kernel = replace(kernel, 'counter burrow_engine_drops {\n\t}', 'counter burrow_engine_drops {\n\t\tpackets 5 bytes 300\n\t}');
	config({});
	PUB.publish('update');
	ok('a table deleted: its drops are added too', pubstate().drops_total == 15, pubstate());
}

// ── an engine's configuration, procd losing it, and what is not recorded ─
{
	let activate = function() {
		let ps = pubstate();
		ps.instances.main.activated_epoch = ps.epoch;
		put_pubstate(ps);
	};
	let own = () => json(readfile(STATE + '/tunnels.json') || '{}');
	let running_start = function() {
		reset();
		config({ main: MAIN });
		let i = ready_intent('pv_main');
		put_intent('pv_main', i);
		PUB.publish('update');
		activate();
		PUB.publish('update');
		return i;
	};
	let real_set = PUB.io.service_set, real_kill = PUB.io.kill, real_sleep = PUB.io.sleep;

	// procd lost the service and its processes (it was restarted): the
	// engine is started again, on its configuration, which stays.
	let i = running_start();
	let old = procd.pv_main.pid;
	proc_gone(old);
	procd = {};
	svc_calls = [];
	let r = PUB.publish('update');
	ok('an engine procd no longer lists is started again', procd.pv_main != null && procd.pv_main.pid != old &&
		r.engines == null, [ r, svc_calls, procd ]);
	ok('on its configuration, which the stop before it left in place', procd.pv_main != null &&
		stat(procd.pv_main.command[2]) != null && procd.pv_main.command[2] == i.argv[2], [ svc_calls, procd ]);
	ok('and which still passes the check admission made', E.config_ready('pv_main', i.gen, i.config_sha) == null,
		E.config_ready('pv_main', i.gen, i.config_sha));
	ok('its new identity is recorded', procd.pv_main != null &&
		(pubstate().instances.main.engine || {}).pid == procd.pv_main.pid, pubstate().instances.main);

	// procd lost the service while the process lives: it is ended before
	// the engine is set again, and the configuration stays.
	i = running_start();
	old = procd.pv_main.pid;
	procd = {};
	svc_calls = [];
	r = PUB.publish('update');
	ok('procd lost the service, the process lives: it is ended before the engine is set again',
		stat(PROC + '/' + old) == null && index(svc_calls, 'kill ' + old + ' TERM') >= 0 &&
		index(svc_calls, 'kill ' + old + ' TERM') < index(svc_calls, 'set pv_main') &&
		procd.pv_main != null && stat(procd.pv_main.command[2]) != null, [ svc_calls, procd ]);

	// A stop interrupted (the publication killed while it waited for the
	// engine to exit), then the same generation wanted again.
	i = running_start();
	put_intent('pv_main', { run: false, reason: 'not ready to attach: the TUN pv_main is not up' });
	let straggler = 7777;
	proc_write(straggler, i.argv, 427);
	PUB.io.sleep = function(ms) { die('the publication is killed here'); };
	try { PUB.publish('update'); } catch (e) { }
	PUB.io.sleep = real_sleep;
	proc_gone(straggler);
	let i2 = ready_intent('pv_main');
	put_intent('pv_main', i2);
	svc_calls = [];
	r = PUB.publish('update');
	ok('a stop interrupted, the same generation wanted again: started on its configuration, still there',
		procd.pv_main != null && stat(procd.pv_main.command[2]) != null &&
		E.config_ready('pv_main', i2.gen, i2.config_sha) == null, [ r, svc_calls, procd ]);

	// A configuration gone between admission and the set (not now): the
	// engine is not set on it, and the answer says why.
	i = running_start();
	old = procd.pv_main.pid;
	proc_gone(old);
	procd = {};
	let real_stop_kill = PUB.io.kill;
	PUB.io.kill = function(pid, sig) {
		unlink(i.argv[2]);
		return real_stop_kill(pid, sig);
	};
	proc_write(8800, i.argv, 427);
	svc_calls = [];
	r = PUB.publish('update');
	PUB.io.kill = real_stop_kill;
	ok('a configuration gone after admission: the engine is not set on it, and the answer says so',
		procd.pv_main == null && index(svc_calls, 'set pv_main') < 0 && index(r.engines || '', 'not ready') >= 0,
		[ r, svc_calls ]);
	proc_gone(8800);

	// An instance deleted from the configuration while its engine runs.
	i = running_start();
	let pid = procd.pv_main.pid;
	config({});
	svc_calls = [];
	r = PUB.publish('update');
	ok('an instance deleted from the configuration: its engine is stopped', procd.pv_main == null &&
		stat(PROC + '/' + pid) == null, [ svc_calls, procd ]);

	// procd respawned the engine under another pid.
	i = running_start();
	pid = procd.pv_main.pid;
	proc_gone(pid);
	let again = next_pid++;
	proc_write(again, procd.pv_main.command, 0);
	procd.pv_main.pid = again;
	svc_calls = [];
	r = PUB.publish('update');
	ok('a respawned engine that runs as root: refused and stopped', procd.pv_main == null &&
		type((pubstate().instances.main || {}).refused) == 'object' && stat(PROC + '/' + again) == null,
		[ svc_calls, procd, pubstate().instances.main ]);
	i = running_start();
	pid = procd.pv_main.pid;
	proc_gone(pid);
	again = next_pid++;
	proc_write(again, procd.pv_main.command, 427);
	procd.pv_main.pid = again;
	r = PUB.publish('update');
	ok('a respawned engine of the engine user: its new identity is recorded',
		((pubstate().instances.main || {}).engine || {}).pid == again && procd.pv_main.pid == again,
		pubstate().instances.main);
	ok('and counted as a restart of the same generation; another publication of it counts nothing more',
		pubstate().instances.main.engine.restarts == 1 && PUB.publish('update') != null &&
		pubstate().instances.main.engine.restarts == 1, pubstate().instances.main.engine);
	let since = pubstate().instances.main.engine.since;
	ok('when it was first seen is the wall clock', type(since) == 'int' && since <= time() && since > time() - 600, since);

	// A refused engine whose stop cannot be finished: the answer says so.
	reset();
	config({ main: MAIN });
	i = ready_intent('pv_main');
	put_intent('pv_main', i);
	PUB.publish('update');
	activate();
	as_uid = 0;
	let root_pid = null;
	PUB.io.service_set = function(payload) {
		let was = procd.pv_main ? procd.pv_main.pid : null;
		let a = real_set(payload);
		if (procd.pv_main)
			root_pid = procd.pv_main.pid;
		else if (was != null)
			proc_write(was, i.argv, 0);
		return a;
	};
	r = PUB.publish('update');
	PUB.io.service_set = real_set;
	as_uid = 427;
	ok('a refused engine whose stop is owed: the answer says a stop is owed', pubstate().instances.main.stop_debt != null &&
		index(r.engines || '', 'a stop is owed for pv_main') >= 0, [ r, pubstate().instances.main ]);
	if (root_pid != null)
		proc_gone(root_pid);
	PUB.publish('update');

	// procd takes the set but does not answer the list after it.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.io.service_set = function(payload) {
		let a = real_set(payload);
		procd_down = true;
		return a;
	};
	r = PUB.publish('update');
	PUB.io.service_set = real_set;
	procd_down = false;
	ok('procd does not answer after the set: the answer says the engines are not checked',
		index(r.engines || '', 'not checked') >= 0, r);
	r = PUB.publish('update');
	ok('and the next publication checks it', r.engines == null && pubstate().instances.main.engine != null, r);

	// The engine user fails its check: procd is not asked, and the answer
	// says the check failed, not that procd refused.
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:0:burrowtun:/var:/bin/false\n');
	svc_calls = [];
	r = PUB.publish('update');
	writefile(ROOT + '/etc/passwd', PASSWD);
	ok('a failed engine user check is reported as such, and procd is not set',
		index(r.engines || '', 'engine user') >= 0 && index(r.engines || '', 'procd did not take') < 0 &&
		!length(filter(svc_calls, (c) => substr(c, 0, 3) == 'set')), [ r, svc_calls ]);

	// A disable: the claims stay while anything of the engine is known or
	// cannot be ruled out.
	let immortal = 6100;
	PUB.io.kill = function(pid, sig) { push(svc_calls, 'kill ' + pid + ' ' + sig); if (pid != immortal) proc_gone(pid); return true; };
	i = running_start();
	proc_write(immortal, i.argv, 427);
	writefile(STATE + '/tunnels.json', '{ "pv_main": ');
	config({ main: { ...MAIN, enabled: '0' } });
	put_intent('pv_main', { run: false, teardown: 'disable' });
	r = PUB.publish('update');
	ok('the ownership record unreadable, the engine recorded and alive: the guest stays guarded',
		guarded(kernel, 'br-guest'), [ r, kernel ]);
	ok('and the unreadable record is not overwritten', readfile(STATE + '/tunnels.json') == '{ "pv_main": ',
		readfile(STATE + '/tunnels.json'));
	ok('and the publication says the engine is owed a stop', index(r.engines || '', 'pv_main') >= 0, r);
	proc_gone(immortal);
	r = PUB.publish('update');
	ok('the engine gone but the record still unreadable: the guest still stays guarded', guarded(kernel, 'br-guest'),
		[ r, kernel ]);
	unlink(STATE + '/tunnels.json');
	PUB.publish('update');
	r = PUB.publish('update');
	ok('once the record reads again and nothing of the engine is left: released', kernel == null, [ r, kernel ]);

	// Other instances' records in a record file that cannot be read: kept.
	reset();
	config({ main: MAIN, two: TWO });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	PUB.publish('update');
	let text = readfile(STATE + '/tunnels.json');
	writefile(STATE + '/tunnels.json', substr(text, 0, length(text) - 2));
	let bad = readfile(STATE + '/tunnels.json');
	config({ main: { ...MAIN, enabled: '0' }, two: TWO });
	put_intent('pv_main', { run: false, teardown: 'disable' });
	r = PUB.publish('update');
	ok('a record file that cannot be read is left as it is: no other instance\'s record is lost',
		readfile(STATE + '/tunnels.json') == bad && guarded(kernel, 'br-guest'), [ r, readfile(STATE + '/tunnels.json') ]);
	// An enabled, committed instance whose engine is not started yet, the
	// record file cannot be read, and a process of root names an engine's
	// configuration (it may be one): the engine is not admitted.
	let maybe = 6200;
	let root_engine = () => proc_write(maybe, [ D.binary, '-c', TUNNEL_DIR + '/pv_two/engine-' +
		E.sha256('another') + '.toml' ], 0);
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	activate();
	writefile(STATE + '/tunnels.json', '{ "pv_two": ');
	root_engine();
	svc_calls = [];
	r = PUB.publish('update');
	ok('no engine is admitted while the record file cannot be read and an engine may be alive', procd.pv_main == null &&
		!has(kernel, '185.199.0.10') && readfile(STATE + '/tunnels.json') == '{ "pv_two": ', [ r, svc_calls, procd ]);
	ok('and the answer names the record, and why it is kept', index(r.engines || '', 'tunnels.json cannot be read and ' +
		'process ' + maybe + ' may be an engine') >= 0, r);
	unlink(STATE + '/tunnels.json');
	r = PUB.publish('update');
	ok('and it is admitted once the file reads again', procd.pv_main != null && has(kernel, '185.199.0.10'), [ r, procd ]);
	proc_gone(maybe);

	// A disabled instance whose engine only pubstate records: procd lost it,
	// its record file is gone, no stop owed; its process lives on. The
	// claims stay at the publication that stops it.
	i = running_start();
	old = procd.pv_main.pid;
	procd = {};
	unlink(STATE + '/tunnels.json');
	config({ main: { ...MAIN, enabled: '0' } });
	put_intent('pv_main', { run: false, teardown: 'disable' });
	let at_load = null, kill_before = PUB.io.kill;
	PUB.io.after_apply = function() {
		if (at_load == null)
			at_load = guarded(kernel, 'br-guest');
	};
	PUB.io.kill = function(pid, sig) { push(svc_calls, 'kill ' + pid + ' ' + sig); if (pid != old) proc_gone(pid); return true; };
	r = PUB.publish('update');
	PUB.io.after_apply = null;
	ok('only pubstate records the engine (procd lost it, no record file): the guest stays guarded',
		at_load !== false && guarded(kernel, 'br-guest') && pubstate().instances.main != null, [ r, at_load, kernel ]);
	PUB.io.kill = kill_before;
	proc_gone(old);
	PUB.publish('update');
	r = PUB.publish('update');
	ok('and goes once the engine is stopped', kernel == null, [ r, kernel ]);

	// A disabled instance, nothing of its engine recorded anywhere but a
	// record file that cannot be read, and a process of root that names an
	// engine's configuration: the claims stay while it may be an engine.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	writefile(STATE + '/tunnels.json', '{ "pv_main": ');
	root_engine();
	config({ main: { ...MAIN, enabled: '0' } });
	r = PUB.publish('update');
	ok('a record file that cannot be read, an engine that may be alive: a disabled instance\'s claims stay',
		guarded(kernel, 'br-guest') && readfile(STATE + '/tunnels.json') == '{ "pv_main": ', [ r, kernel ]);
	proc_gone(maybe);
	r = PUB.publish('update');
	ok('and go once nothing of an engine can be alive: the record set aside', kernel == null &&
		stat(STATE + '/tunnels.json') == null && readfile(STATE + '/tunnels.json.bad') == '{ "pv_main": ', [ r, kernel ]);
	unlink(STATE + '/tunnels.json.bad');

	// procd runs an engine that nothing records (the publication that set
	// it was killed before it wrote anything).
	reset();
	config({ main: MAIN });
	i = ready_intent('pv_main');
	put_intent('pv_main', i);
	PUB.publish('update');
	activate();
	let before_ps = readfile(TUNNEL_DIR + '/pubstate.json');
	PUB.publish('update');
	writefile(TUNNEL_DIR + '/pubstate.json', before_ps);
	unlink(STATE + '/tunnels.json');
	proc_write(immortal, i.argv, 427);
	config({ main: { ...MAIN, enabled: '0' } });
	put_intent('pv_main', { run: false, teardown: 'disable' });
	let at_drop = null;
	PUB.io.service_set = function(payload) {
		if (procd.pv_main != null && payload.instances.pv_main == null && at_drop == null)
			at_drop = guarded(kernel, 'br-guest');
		return real_set(payload);
	};
	r = PUB.publish('update');
	ok('an engine procd runs that nothing records: the guest is guarded when it is dropped, and after',
		at_drop === true && guarded(kernel, 'br-guest'), [ r, at_drop, kernel ]);
	proc_gone(immortal);
	r = PUB.publish('update');
	ok('once it is stopped, the claims go', kernel == null, [ r, kernel ]);
	PUB.io.service_set = real_set;
	// procd that cannot be asked, an instance disabled with nothing
	// recorded: the claims stay, procd may run its engine.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	put_pubstate({ ...pubstate() });
	config({ main: { ...MAIN, enabled: '0' } });
	procd_down = true;
	r = PUB.publish('update');
	ok('procd cannot be asked: a disabled instance\'s claims stay', guarded(kernel, 'br-guest'), [ r, kernel ]);
	procd_down = false;
	r = PUB.publish('update');
	ok('procd answers, nothing of the engine: released', kernel == null, [ r, kernel ]);
	PUB.io.kill = real_kill;

	// A record file of zero length after a power cut, at boot: nothing of
	// an engine is alive, procd lists nothing, pubstate is gone. The record
	// is set aside and the engine runs again with no hand on the router.
	reset();
	config({ main: MAIN });
	i = ready_intent('pv_main');
	put_intent('pv_main', i);
	writefile(STATE + '/tunnels.json', '');
	r = PUB.publish('boot');
	ok('a zero-length record at boot, nothing of an engine alive: set aside, logged as such, the guest guarded',
		stat(STATE + '/tunnels.json') == null && readfile(STATE + '/tunnels.json.bad') == '' &&
		guarded(kernel, 'br-guest') && r.engines == null, [ r, kernel ]);
	activate();
	r = PUB.publish('update');
	ok('and once its claims are committed the engine runs again', procd.pv_main != null &&
		own().pv_main != null && own().pv_main.state == 'active', [ r, procd, own() ]);
	// One copy only, overwritten by the next.
	writefile(STATE + '/tunnels.json', '{');
	procd_reset();
	put_pubstate({ ...pubstate(), instances: { main: { ...pubstate().instances.main, engine: null } } });
	r = PUB.publish('update');
	ok('a second unreadable record replaces the first copy', readfile(STATE + '/tunnels.json.bad') == '{' &&
		procd.pv_main != null, [ r, procd ]);
	unlink(STATE + '/tunnels.json.bad');

	// The same record with an engine process alive (the engine user's,
	// naming its configuration; procd lost it): nothing is moved, no engine
	// is admitted, and the answer says the record is why.
	i = running_start();
	let alive = procd.pv_main.pid;
	procd = {};
	put_pubstate({ ...pubstate(), instances: { main: { ...pubstate().instances.main, engine: null } } });
	writefile(STATE + '/tunnels.json', '');
	svc_calls = [];
	r = PUB.publish('update');
	ok('a zero-length record and an engine process alive: the record is kept as it is',
		readfile(STATE + '/tunnels.json') == '' && stat(STATE + '/tunnels.json.bad') == null, r);
	ok('no engine is started', procd.pv_main == null && !length(filter(svc_calls, (c) => substr(c, 0, 3) == 'set')),
		[ r, svc_calls ]);
	ok('and the publication says the record is why, and what is alive', index(r.engines || '',
		'the ownership record ' + STATE + '/tunnels.json cannot be read and engine process ' + alive + ' is alive') == 0, r);
	ok('the guest stays guarded meanwhile', guarded(kernel, 'br-guest'), kernel);
	proc_gone(alive);
	r = PUB.publish('update');
	ok('once it is gone, the record is set aside and the engine started', stat(STATE + '/tunnels.json.bad') != null &&
		procd.pv_main != null && r.engines == null, [ r, procd ]);
	unlink(STATE + '/tunnels.json.bad');
	// procd that cannot be asked, or that lists an engine, or a stop owed in
	// pubstate: kept, each named.
	for (let c in [
		[ 'procd cannot be asked', () => { procd_down = true; }, 'procd cannot be asked about the engines' ],
		[ 'procd lists an engine', () => {}, 'procd lists an engine' ],
		[ 'pubstate records a stop owed', () => {
			proc_gone(procd.pv_main.pid);
			procd = {};
			put_pubstate({ ...pubstate(), instances: { main: { ...pubstate().instances.main, engine: null,
				stop_debt: 'the engine did not stop' } } }); }, 'pubstate records an engine of main' ]
	]) {
		i = running_start();
		writefile(STATE + '/tunnels.json', '');
		c[1]();
		r = PUB.publish('update');
		procd_down = false;
		ok('an unreadable record, ' + c[0] + ': kept, and named in the answer', readfile(STATE + '/tunnels.json') == '' &&
			index(r.engines || '', 'cannot be read and ' + c[2]) >= 0, r);
	}

	// A disabled instance that still drains (its stop owed) keeps its guard
	// and loses its pair; so does one on uninstall.
	let pair = () => kernel != null && (has(kernel, '"br-guest" . "pv_main"') || has(kernel, '"pv_main" . "br-guest"'));
	let immortal2 = 6150;
	for (let c in [ [ 'disabled', function() {
			config({ main: { ...MAIN, enabled: '0' } });
			put_intent('pv_main', { run: false, teardown: 'disable' });
			return PUB.publish('update');
		} ], [ 'on uninstall', function() { return PUB.publish('uninstall'); } ] ]) {
		i = running_start();
		let before = pair();
		proc_write(immortal2, i.argv, 427);
		PUB.io.kill = function(pid, sig) { if (pid != immortal2) proc_gone(pid); return true; };
		r = c[1]();
		ok('committed and running, then ' + c[0] + ' with the stop owed: the guest stays guarded, its pair goes',
			before && guarded(kernel, 'br-guest') && !pair() && pubstate().instances.main.stop_debt != null, [ r, kernel ]);
		proc_gone(immortal2);
		PUB.io.kill = real_kill;
	}

	// What the daemon's tick asks: whether anything of an engine is
	// recorded.
	reset();
	config({ wgonly: WG });
	PUB.publish('update');
	ok('a WireGuard-only router records nothing of an engine', PUB.engines_recorded() === false &&
		!length(svc_calls), svc_calls);
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	ok('a process instance with no engine yet: nothing recorded', PUB.engines_recorded() === false);
	i = running_start();
	ok('an engine running: recorded', PUB.engines_recorded() === true);
	reset();
	writefile(STATE + '/tunnels.json', '{ "pv_main": ');
	ok('a record file that cannot be read counts as recorded', PUB.engines_recorded() === true);
	unlink(STATE + '/tunnels.json');
	reset();
	put_pubstate({ epoch: 1, instances: { main: { tun: 'pv_main', stop_debt: 'the engine did not stop' } } });
	ok('a stop owed that only pubstate records counts as recorded', PUB.engines_recorded() === true);
	put_pubstate({ epoch: 1, instances: { main: { tun: 'pv_main', engine: { gen: 'x', pid: 1 } } } });
	ok('an engine that only pubstate records counts as recorded', PUB.engines_recorded() === true);
	put_pubstate({ epoch: 1, instances: { main: { tun: 'pv_main' } } });
	ok('an instance with neither: nothing recorded', PUB.engines_recorded() === false);

	// An instance deleted from the configuration whose engine only pubstate
	// records (the record file gone): procd is asked, the engine stopped.
	i = running_start();
	pid = procd.pv_main.pid;
	unlink(STATE + '/tunnels.json');
	config({});
	svc_calls = [];
	r = PUB.publish('update');
	ok('an instance deleted, its engine only in pubstate: procd is asked and the engine stopped',
		procd.pv_main == null && stat(PROC + '/' + pid) == null, [ r, svc_calls, procd ]);

	// The publication's state cannot be read while an engine runs: the
	// engine is stopped before the table that guards its claims is touched,
	// and with nothing of an engine left the state is set aside and rebuilt
	// in the same publication.
	i = running_start();
	pid = procd.pv_main.pid;
	writefile(TUNNEL_DIR + '/pubstate.json', '{');
	let order = [];
	let real_set2 = PUB.io.service_set, real_nft2 = PUB.io.nft;
	PUB.io.service_set = function(p) {
		push(order, 'set ' + join(',', sort(keys(p.instances))));
		return real_set2(p);
	};
	PUB.io.nft = function(args) {
		if (args[0] == '-f' || args[0] == 'delete')
			push(order, 'nft ' + args[0]);
		return real_nft2(args);
	};
	r = PUB.publish('update');
	PUB.io.service_set = real_set2;
	PUB.io.nft = real_nft2;
	let rebuilt = null;
	try { rebuilt = pubstate(); } catch (e) { rebuilt = null; }
	ok('the publication\'s state cannot be read while an engine runs: the engine is stopped before the table is ' +
		'touched, then the state is set aside and rebuilt', r.ok === true && procd.pv_main == null &&
		stat(PROC + '/' + pid) == null && order[0] == 'set ' && readfile(TUNNEL_DIR + '/pubstate.json.bad') == '{' &&
		type(rebuilt) == 'object' && type(rebuilt.instances) == 'object', [ r, order, svc_calls ]);
	unlink(TUNNEL_DIR + '/pubstate.json.bad');

	// procd refuses the stop: the state that cannot be read is kept as it
	// is, and the table is not touched, until the engines are stopped.
	i = running_start();
	pid = procd.pv_main.pid;
	writefile(TUNNEL_DIR + '/pubstate.json', '{');
	let loads_n = nft_loads(), kernel_was = kernel;
	set_fails = true;
	r = PUB.publish('update');
	set_fails = false;
	ok('the publication\'s state cannot be read and procd refuses the engine\'s stop: the state is kept as it is, ' +
		'the table untouched, and the publication says why', r.ok !== true && index(r.error || '', 'cannot be read') >= 0 &&
		readfile(TUNNEL_DIR + '/pubstate.json') == '{' && nft_loads() == loads_n && kernel == kernel_was &&
		procd.pv_main != null, [ r, svc_calls ]);
	r = PUB.publish('update');
	rebuilt = null;
	try { rebuilt = pubstate(); } catch (e) { rebuilt = null; }
	ok('once procd takes the stop, the next publication stops the engine and repairs the state', r.ok === true &&
		procd.pv_main == null && type(rebuilt) == 'object' && type(rebuilt.instances) == 'object', [ r, svc_calls ]);
	unlink(TUNNEL_DIR + '/pubstate.json.bad');

	// A process instance configured and the engine user failing its check
	// (no such user any more): whether a process of an engine is alive
	// cannot be told, so the state that cannot be read is kept and nothing
	// is published over it.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	kernel_was = kernel;
	writefile(TUNNEL_DIR + '/pubstate.json', '{');
	writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
	loads_n = nft_loads();
	r = PUB.publish('update');
	writefile(ROOT + '/etc/passwd', PASSWD);
	ok('a process instance configured, the engine user failing its check, the publication\'s state unreadable: the ' +
		'state is kept, the table untouched, and the publication says why', r.ok !== true &&
		readfile(TUNNEL_DIR + '/pubstate.json') == '{' && kernel == kernel_was && nft_loads() == loads_n, r);
	// The instance gone from the configuration: the repair has nothing to
	// publish, and the table loaded before is deleted, not left guarding.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	let guarded_first = guarded(kernel, 'br-guest');
	config({});
	writefile(TUNNEL_DIR + '/pubstate.json', '{');
	r = PUB.publish('update');
	ok('the publication\'s state repaired with nothing left to publish: the table loaded before is deleted',
		guarded_first && r.ok === true && kernel == null, [ r, kernel != null ]);
	unlink(TUNNEL_DIR + '/pubstate.json.bad');

	// What the repair keeps of the bindings: a claim published, then not
	// admitted by the publication that repairs, stays guarded as it does
	// over a state that can be read: when netifd does not answer for that
	// one publication, and when the configuration refuses the claim (the
	// guest turned into a DHCP way out on its own bridge, while the router's
	// own way out is still the real WAN: the configuration not in effect).
	let saved_dump = dump;
	for (let each_mode in [ 'readable', 'unreadable' ]) {
		let m = each_mode;
		kclear();
		reset();
		config({ main: MAIN });
		PUB.publish('update');
		let before = guarded(kernel, 'br-guest');
		dump = null;
		if (m == 'unreadable')
			writefile(TUNNEL_DIR + '/pubstate.json', '{');
		r = PUB.publish('update');
		let after = guarded(kernel, 'br-guest');
		dump = saved_dump;
		let r2 = PUB.publish('update');
		ok(sprintf('a publication state that is %s, netifd silent for one publication: the guest stays guarded%s', m,
			(m == 'unreadable') ? ' through the repair, and after it' : ''), before && after &&
			guarded(kernel, 'br-guest') && (m == 'readable' || stat(TUNNEL_DIR + '/pubstate.json.bad') != null),
			[ r, r2 ]);
		unlink(TUNNEL_DIR + '/pubstate.json.bad');

		kclear();
		reset();
		config({ main: MAIN });
		PUB.publish('update');
		before = guarded(kernel, 'br-guest');
		config({ main: MAIN }, network({ guest: { '.type': 'interface', proto: 'dhcp', device: 'br-guest' } }));
		global.MOCK_UCI.firewall.zw.network = [ 'wan', 'guest' ];
		kroute('4', 'self', { dst: '1.1.1.1', gateway: '203.0.113.1', dev: 'eth1' });
		kroute('6', 'self', { dst: '2606:4700:4700::1111', gateway: 'fe80::1', dev: 'eth1' });
		dump = { interface: [ ...saved_dump.interface, LAN_UP ] };
		if (m == 'unreadable')
			writefile(TUNNEL_DIR + '/pubstate.json', '{');
		r = PUB.publish('update');
		dump = saved_dump;
		ok(sprintf('a publication state that is %s, the claim refused by a configuration not in effect: the guest ' +
			'stays guarded', m), before && guarded(kernel, 'br-guest'), r);
		unlink(TUNNEL_DIR + '/pubstate.json.bad');
	}
	kclear();

	// Only what the table in the kernel guards is seeded: guest published,
	// then iot added to the instance in the configuration and never
	// published; the state unreadable and netifd silent. The repair keeps
	// guest guarded and does not begin guarding iot, which no admission gave.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	let seeded_before = { guest: guarded(kernel, 'br-guest'), iot: guarded(kernel, 'br-iot') };
	config({ main: { ...MAIN, source_network: [ 'guest', 'iot' ] } });
	writefile(TUNNEL_DIR + '/pubstate.json', '{');
	dump = null;
	r = PUB.publish('update');
	dump = saved_dump;
	let seeded = (pubstate() || {}).instances || {};
	ok('the state unreadable, netifd silent: the device the table guards stays guarded, and a network added since, ' +
		'which no admission gave, is not guarded by the repair', seeded_before.guest && !seeded_before.iot &&
		r.ok === true && guarded(kernel, 'br-guest') && !guarded(kernel, 'br-iot') &&
		sprintf('%J', (seeded.main || {}).last_safe_claims) == sprintf('%J', [ { net: 'guest', dev: 'br-guest' } ]),
		[ r, seeded ]);
	unlink(TUNNEL_DIR + '/pubstate.json.bad');

	// A disabled instance whose stop is owed because procd did not answer;
	// procd answers later: the tick's publication stops it.
	i = running_start();
	pid = procd.pv_main.pid;
	config({ main: { ...MAIN, enabled: '0' } });
	put_intent('pv_main', { run: false, teardown: 'disable' });
	procd_down = true;
	r = PUB.publish('update');
	ok('a disable while procd does not answer: the stop is owed, the guest stays guarded',
		procd.pv_main != null && guarded(kernel, 'br-guest') && r.engines != null, [ r, procd ]);
	procd_down = false;
	// The daemon's tick, as it runs it (burrow.reconcile tick_jobs): the
	// instance is disabled, so the only job is the publication. Its probes
	// are recorded, not sent.
	let RC = require('burrow.reconcile');
	let probed = [];
	RC.io.probe = (n) => push(probed, n);
	let recovered = [];
	RC.io.recover = (n) => push(recovered, n);
	let jobs = RC.tick_jobs(cursor());
	ok('the tick has one job: the publication, since an engine is recorded', length(jobs) == 1, length(jobs));
	r = (type(jobs[0]) == 'object' && type(jobs[0].run) == 'function') ? jobs[0].run() : {};
	ok('the tick\'s publication stops it, and the claims go', procd.pv_main == null && stat(PROC + '/' + pid) == null &&
		kernel == null && PUB.engines_recorded() === false && r.ok === true, [ r, procd, kernel ]);
	ok('and with nothing recorded and no enabled process instance, the tick has no job',
		length(RC.tick_jobs(cursor())) == 0);
	reset();
	config({ wgonly: WG });
	PUB.publish('update');
	ok('a WireGuard-only router: no job at all', length(RC.tick_jobs(cursor())) == 0 && !length(svc_calls), svc_calls);
	config({ main: MAIN, wgonly: WG });
	ok('an enabled process instance, nothing recorded: one job, its reconcile', length(RC.tick_jobs(cursor())) == 1);

	// Which instance each job reconciles: the jobs are run after the list is
	// built, as the daemon runs them.
	let real_with = RC.io.with_instance;
	let seen = [];
	RC.io.with_instance = function(name, fn, wait_ms, held) {
		push(seen, name);
		return { ok: false, error: 'not run here' };
	};
	let reconciled = function(cfg) {
		reset();
		config(cfg);
		seen = [];
		probed = [];
		recovered = [];
		let js = RC.tick_jobs(cursor());
		for (let i = 0; i < length(js); i++)
			js[i].run();
		return [ ...seen ];
	};
	let s = reconciled({ main: MAIN, wgonly: WG });
	ok('a process instance with a WireGuard instance after it in the list: the tick reconciles the process instance',
		length(s) == 1 && s[0] == 'main', s);
	s = reconciled({ alpha: WG, main: MAIN });
	ok('the same two with the process instance last in the list: reconciled', length(s) == 1 && s[0] == 'main', s);
	s = reconciled({ main: MAIN, second: TWO });
	ok('two process instances: each is reconciled once, in the order of the list',
		length(s) == 2 && s[0] == 'main' && s[1] == 'second', s);
	s = reconciled({ main: MAIN, zoff: { ...TWO, enabled: '0' } });
	ok('a disabled process instance after it in the list: the enabled one is reconciled', length(s) == 1 && s[0] == 'main', s);
	s = reconciled({ aoff: { ...TWO, enabled: '0' }, main: MAIN, wgonly: WG, zsecond: TWO });
	ok('a disabled instance, a WireGuard instance and two enabled process instances: the two, each once',
		length(s) == 2 && s[0] == 'main' && s[1] == 'zsecond', s);
	ok('and each reconcile is followed by the probe of the same instance', sprintf('%J', probed) == '[ "main", "zsecond" ]',
		probed);
	ok('and by the recovery of the same instance', sprintf('%J', recovered) == '[ "main", "zsecond" ]', recovered);
	// Each job runs under a deadline of its own: what it runs that heeds
	// one (bounded commands, provider calls) ends by then.
	{
		let C = require('burrow.common');
		let left = [], outside = C.time_left();
		RC.io.probe = (n) => push(left, C.time_left());
		RC.io.recover = (n) => push(left, C.time_left());
		reconciled({ main: MAIN });
		ok('a job of the tick runs under its deadline (' + RC.TICK_JOB_MOST_S + ' s), the probe and the recovery in it',
			outside == null && length(left) == 2 && type(RC.TICK_JOB_MOST_S) == 'int' && type(left[0]) == 'int' &&
			type(left[1]) == 'int' && left[0] > RC.TICK_JOB_MOST_S - 5 &&
			left[0] <= RC.TICK_JOB_MOST_S && left[1] <= left[0] && C.time_left() == null, [ left, outside ]);
		ok('and that deadline is four ticks', RC.TICK_JOB_MOST_S * 1000 == 4 * C.TICK_MS);
		RC.io.probe = (n) => push(probed, n);
		RC.io.recover = (n) => push(recovered, n);
	}
	RC.io.with_instance = real_with;
}

// ── an unreadable ownership record: what keeps it ───────────────────────
{
	let commit = function() {
		let ps = pubstate();
		ps.instances.main.activated_epoch = ps.epoch;
		put_pubstate(ps);
	};
	let BAD = STATE + '/tunnels.json.bad';
	let fresh = function() {
		reset();
		unlink(BAD);
		config({ main: MAIN });
		let i = ready_intent('pv_main');
		put_intent('pv_main', i);
		return i;
	};

	// /proc cannot be listed to its end: no engine is ruled out.
	fresh();
	writefile(STATE + '/tunnels.json', '');
	chmod(PROC, 0o000);
	let r = PUB.publish('boot');
	chmod(PROC, 0o755);
	ok('a zero-length record while /proc cannot be listed: kept, and the answer says why',
		readfile(STATE + '/tunnels.json') == '' && stat(BAD) == null && index(r.engines || '', 'cannot be listed') >= 0, r);

	// pubstate still records an engine (no stop owed), procd lists none
	// and no such process is found: kept while pubstate records it.
	fresh();
	PUB.publish('update');
	commit();
	PUB.publish('update');
	let pid = (procd.pv_main || {}).pid;
	let recorded = type((pubstate().instances.main || {}).engine) == 'object';
	proc_gone(pid);
	procd = {};
	writefile(STATE + '/tunnels.json', '');
	r = PUB.publish('update');
	ok('an unreadable record while pubstate records an engine: kept in that publication, and named',
		recorded && stat(BAD) == null && index(r.engines || '', 'pubstate records an engine of main') >= 0, r);

	// The record cannot be renamed (its directory is not writable): not
	// taken as set aside.
	fresh();
	writefile(STATE + '/tunnels.json', '');
	chmod(STATE, 0o500);
	r = PUB.publish('boot');
	chmod(STATE, 0o700);
	ok('a record that cannot be set aside is reported, and no engine is admitted',
		readfile(STATE + '/tunnels.json') == '' && index(r.engines || '', 'cannot be set aside') >= 0 &&
		procd.pv_main == null, r);
	unlink(STATE + '/tunnels.json');

	// Kept only because the engine user fails its check: it stays kept, and
	// the tick publishes for it alone at most once per 5 min.
	fresh();
	PUB.publish('update');
	writefile(STATE + '/tunnels.json', '');
	writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:0:burrowtun:/var:/bin/false\n');
	config({});
	let real_now = PUB.io.now, t = 1000000;
	PUB.io.now = () => t;
	r = PUB.publish('update');
	let gaps = [];
	for (let i = 0; i < 20; i++) {
		t += 30;
		if (PUB.engines_recorded()) {
			push(gaps, t);
			PUB.publish('update');
		}
	}
	writefile(ROOT + '/etc/passwd', PASSWD);
	ok('a record kept because the engine user fails its check: kept, the answer names that check',
		readfile(STATE + '/tunnels.json') == '' && stat(BAD) == null &&
		index(r.engines || '', 'the engine user fails its check') >= 0, r);
	ok('and over ten minutes of ticks the tick publishes for it twice, 5 min apart',
		length(gaps) == 2 && gaps[1] - gaps[0] == PUB.OWN_BAD_SLOW_S, gaps);
	// Once the check passes again the next publication (at most 5 min on)
	// sets the record aside.
	t += PUB.OWN_BAD_SLOW_S;
	ok('the check passing again: the tick publishes, and the record is set aside',
		PUB.engines_recorded() === true && PUB.publish('update').ok === true && stat(BAD) != null &&
		stat(STATE + '/tunnels.json') == null, readfile(TUNNEL_DIR + '/pubstate.json'));
	// Kept for another reason (the record cannot be set aside): the tick
	// asks again at the next tick, not 5 min later.
	fresh();
	PUB.publish('update');
	writefile(STATE + '/tunnels.json', '');
	config({});
	chmod(STATE, 0o500);
	r = PUB.publish('update');
	let kept_at = pubstate().own_bad_at;
	t += 30;
	let again_soon = PUB.engines_recorded();
	chmod(STATE, 0o700);
	ok('a record kept because it cannot be set aside: the tick publishes again at the next tick',
		index(r.engines || '', 'cannot be set aside') >= 0 && kept_at == t - 30 && again_soon === true, r);
	unlink(STATE + '/tunnels.json');
	// Kept because an engine may be alive: the tick asks at every tick.
	fresh();
	proc_write(6300, [ D.binary, '-c', E.tunnel_dir() + '/pv_main/engine-' + E.sha256('x') + '.toml' ], 427);
	writefile(STATE + '/tunnels.json', '');
	config({});
	r = PUB.publish('update');
	t += 30;
	ok('a record kept because an engine process is alive: the tick publishes again at the next tick',
		index(r.engines || '', 'is alive') >= 0 && PUB.engines_recorded() === true, r);
	proc_gone(6300);
	PUB.io.now = real_now;
	unlink(STATE + '/tunnels.json');
	unlink(BAD);
}

// Within a job the reconcile, then the probe, then the recovery.
{
	let RCN = require('burrow.reconcile');
	let order = [];
	let w0 = RCN.io.with_instance, p0 = RCN.io.probe, r0 = RCN.io.recover;
	RCN.io.with_instance = function(name, fn, wait_ms, held) { push(order, 'reconcile ' + name); return { ok: false, error: 'not run here' }; };
	RCN.io.probe = (n) => push(order, 'probe ' + n);
	RCN.io.recover = (n) => push(order, 'recover ' + n);
	reset();
	config({ main: MAIN });
	let js = RCN.tick_jobs(cursor());
	for (let i = 0; i < length(js); i++)
		js[i].run();
	RCN.io.with_instance = w0;
	RCN.io.probe = p0;
	RCN.io.recover = r0;
	ok('a job reconciles, then probes, then recovers (the recovery sees this tick\'s probe)',
		sprintf('%J', order) == sprintf('%J', [ 'reconcile main', 'probe main', 'recover main' ]), order);
}
// Past the deadline in force no lock is waited for.
{
	let Cm = require('burrow.common');
	let RG = require('burrow.registration');
	let ms_of = function(fn) {
		let t0 = clock(true);
		let res = Cm.with_deadline(Cm.clock.now() - 1, fn);
		let t1 = clock(true);
		return [ res, (t1[0] - t0[0]) * 1000 + int((t1[1] - t0[1]) / 1000000) ];
	};
	let lock = Cm.acquire_owned_lock(PUB.LOCK);
	let a = ms_of(() => PUB.under_lock(() => 1, 2000));
	let b = ms_of(() => PUB.lift_backoff('main'));
	Cm.release_owned_lock(lock);
	ok(sprintf('past the deadline in force a busy publication lock is not waited for (%d ms)', a[1]),
		lock != null && type(a[0]) == 'object' && a[0].held === false && a[1] < 500, a);
	ok(sprintf('nor by the lift of a backoff (%d ms, not its 30 s)', b[1]), b[0] === false && b[1] < 500, b);
	let il = Cm.acquire_owned_lock(RG.instance_lock_path('main'));
	let c = ms_of(() => RG.with_instance('main', () => 'ran'));
	Cm.release_owned_lock(il);
	ok(sprintf('nor a busy instance lock (%d ms, not its 90 s)', c[1]), il != null && type(c[0]) == 'object' &&
		c[0].ok === false && c[1] < 500, c);
}

// ── the private directory, before any engine runs ───────────────────────
// After a boot the run directory is empty, and the engine's user could be
// first at the private directory's name: the publisher has made it, root's
// and 0700, before procd is set to run any engine.
{
	reset();
	config({ main: MAIN });
	put_intent('pv_main', ready_intent('pv_main'));
	PUB.publish('update');
	let ps = pubstate();
	ps.instances.main.activated_epoch = ps.epoch;
	put_pubstate(ps);
	popen('rm -rf ' + RUN + '/burrow').close();
	let at_set = null, set0 = PUB.io.service_set;
	PUB.io.service_set = function(payload) {
		if (at_set == null) {
			let s = lstat(RUN + '/burrow');
			at_set = (s == null) ? 'none' : sprintf('%s %o', s.type, s.mode & 0o7777);
		}
		return set0(payload);
	};
	PUB.publish('update');
	PUB.io.service_set = set0;
	ok('a fresh run directory: the private directory is there, 0700, when procd is first set to run the engine',
		at_set == 'directory 700' && procd.pv_main != null, [ at_set, svc_calls ]);
	// Its name taken by something else: no publication, and the error says why.
	popen('rm -rf ' + RUN + '/burrow; : > ' + RUN + '/burrow').close();
	let r = PUB.publish('update');
	popen('rm -f ' + RUN + '/burrow').close();
	ok('the private directory\'s name taken: nothing is published, and the error names the private directory',
		r.ok === false && index(r.error || '', RUN + '/burrow') >= 0, r);
}

reset();
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PUBLISHER TESTS PASSED');
exit(fails ? 1 : 0);
