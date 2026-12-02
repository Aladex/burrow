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

import { writefile, readfile, mkdir, popen, chmod, unlink, stat } from 'fs';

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
		'/publish-root PATH=' + BIN + ':' + getenv('PATH') + ' ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') +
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
writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:427:burrowtun:/var:/bin/false\n');

// ── the fake nft: a kernel with at most one `inet burrow` table ──────────
let kernel = null;          // the table's text, or null
let calls = [];             // every nft invocation: [ args... ]
let loads = [];             // every batch loaded
let fail_loads = 0;         // the next n loads fail
let fail_full_only = false; // loads of a full batch fail, the fallback loads
PUB.io.nft = function(args) {
	push(calls, args);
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

const TUNNEL_DIR = getenv('BURROW_TUNNEL_DIR');
const STATE = getenv('BURROW_STATE_DIR');
function reset() {
	kernel = null;
	calls = [];
	loads = [];
	fail_loads = 0;
	fail_full_only = false;
	popen('rm -rf ' + TUNNEL_DIR + ' ' + STATE + '/tunnels.json ' + STATE + '/nft').close();
	PUB.io.after_apply = null;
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
		pv_main: { '.type': 'interface', proto: 'burrowtun', vpn_type: 'burrow', addresses: [ '172.16.219.2/32' ] },
		pv_two: { '.type': 'interface', proto: 'burrowtun', vpn_type: 'burrow', addresses: [ '172.16.219.3/32' ] },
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
	routing_table: 'pv_main' };
const TWO = { '.type': 'instance', interface: 'pv_two', enabled: '1', source_network: [ 'kids' ],
	routing_table: 'pv_two' };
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
	ok('it protects the claimed network\'s device, into the instance\'s tunnel only',
		has(loads[0], '"br-guest"') && has(loads[0], '"br-guest" . "pv_main"'), loads[0]);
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

// ── whoever asks, every instance's claims are published ──────────────────
{
	reset();
	config({ main: MAIN, two: TWO });
	PUB.publish('update', { caller: 'main' });
	ok('a publication asked for by one instance carries the other\'s claims too',
		has(kernel, '"br-guest" . "pv_main"') && has(kernel, '"br-kids" . "pv_two"'), kernel);
	PUB.publish('update', { caller: 'two' });
	ok('and so does the next one, asked for by the other', has(kernel, '"br-guest" . "pv_main"') &&
		has(kernel, '"br-kids" . "pv_two"'), kernel);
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
	ok('a device another instance claims is not published for this one', !has(kernel, '"br-kids" . "pv_main"'), kernel);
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
	ok('a disabled instance whose engine is still owned: its guards stay', has(kernel, '"br-guest" . "pv_main"'),
		kernel);
	let ps = pubstate();
	ps.instances.main.stop_debt = 'the engine did not stop';
	put_pubstate(ps);
	unlink(STATE + '/tunnels.json');
	PUB.publish('update');
	ok('a disabled instance with a stop debt: its guards stay', has(kernel, '"br-guest" . "pv_main"'), kernel);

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
	ok('boot with a committed claim and no allocation, ownership or pubstate: the guards load', r.ok &&
		has(kernel, '"br-guest" . "pv_main"'), r);
	ok('rendered from the configuration, not from the stored copy', !has(kernel, 'STALE'), kernel);
	// An instance whose interface is not written yet (claims committed, the
	// registration not done) is a process instance by its option.
	reset();
	config({ main: { ...MAIN, tunnel: 'process' } }, network({ pv_main: null }));
	r = PUB.publish('boot');
	ok('a claim committed before the interface exists is protected at boot', has(kernel, '"br-guest" . "pv_main"'),
		kernel);
}

// ── engines ──────────────────────────────────────────────────────────────
{
	const INTENT = { run: true, gen: 'g1', bound_if: 'eth1', endpoint: { addr: '185.199.0.10', port: 443 },
		envelope: [], dns4: '94.140.14.14' };
	reset();
	config({ main: MAIN });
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
	put_intent('pv_main', INTENT);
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
	writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:427:burrowtun:/var:/bin/false\n');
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
	ok('and the engine uid is confined', has(kernel, 'meta skuid 427 jump engine_egress'), kernel);
	ok('and the publication says it is the boot form', r.loaded == 'boot', r);
	config({ main: { ...MAIN, source_network: [ 'guest', 'wan' ] } });
	reset();
	r = PUB.publish('boot');
	ok('cold boot without netifd: a WAN network is never cut off', has(kernel, '"br-guest"') && !has(kernel, '"eth1"'),
		kernel);
	dump = saved;
	r = PUB.publish('update');
	ok('once netifd answers, the next publication admits the claims in full', r.loaded == 'full' &&
		has(kernel, '"br-guest" . "pv_main"'), r);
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
	ok('the guest protected by the first instance' + what, has(kernel, '"br-guest" . "pv_main"'), kernel);
	for (let c in [ [ 'disabled', { [A]: { ...from_a, enabled: '0' }, [B]: to_b } ],
	                [ 'deleted', { [B]: to_b } ] ]) {
		start();
		config(c[1]);
		let r = PUB.publish('update');
		ok('the first instance ' + c[0] + ' and released in full: the second takes the guest in the same ' +
			'publication' + what, has(kernel, '"br-guest" . "pv_two"') && !has(kernel, '"pv_main"'), r);
		ok('and nothing of it is refused' + what, !length(pubstate().instances[B].claim_refused || []),
			pubstate().instances[B]);
		start();
		writefile(STATE + '/tunnels.json', sprintf('%J', { pv_main: { iface: 'pv_main', kind: 'process',
			state: 'active' } }));
		config(c[1]);
		r = PUB.publish('update');
		let ref = pubstate().instances[B].claim_refused || [];
		ok('the first instance ' + c[0] + ' but still draining: it keeps guarding the guest' + what,
			has(kernel, '"br-guest" . "pv_main"') && !has(kernel, '"pv_two"'), r);
		ok('and the second is refused, saying by whom' + what, length(ref) == 1 &&
			index(ref[0].why, 'claimed by instance ' + A) >= 0, ref);
		unlink(STATE + '/tunnels.json');
		r = PUB.publish('update');
		ok('once it has drained, the next publication hands the guest over' + what,
			has(kernel, '"br-guest" . "pv_two"') && !has(kernel, '"pv_main"'), r);
	}
	// The guest moved from one enabled instance's networks to another's.
	start();
	config({ [A]: { ...from_a, source_network: [ 'kids' ] }, [B]: to_b });
	let r = PUB.publish('update');
	ok('the guest moved from one enabled instance\'s networks to another\'s: taken in the same publication' + what,
		has(kernel, '"br-guest" . "pv_two"') && has(kernel, '"br-kids" . "pv_main"') &&
		!has(kernel, '"br-guest" . "pv_main"'), r);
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
	const TUNS = { pv_three: { '.type': 'interface', proto: 'burrowtun', vpn_type: 'burrow' },
		pv_alt: { '.type': 'interface', proto: 'burrowtun', vpn_type: 'burrow' } };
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
					let guarded = has(kernel, '"' + c.dev + '" . "');
					let listed = false;
					for (let k, v in st.cfg)
						if (v.enabled != '0' && index(v.source_network, c.net) >= 0)
							listed = true;
					let excuse = !listed ? 'c'
						: (c.net == 'guest' && st.gone && !st.nodump && st.live == null && st.down == null) ? 'e'
						: (st.way_out == c.dev) ? 'a'
						: (c.net == 'guest' && st.live != null && st.live != c.dev) ? 'b' : null;
					let status = guarded ? 'guarded' : excuse;
					ok(label + ': ' + c.net + ' on ' + c.dev + ' is ' + (st.want[c.dev] || '?') +
						(guarded ? '' : ' (excused by (' + excuse + '))'),
						(guarded || excuse != null) && status == st.want[c.dev], { status: status, r: r, kernel: kernel });
				}
				for (let d, t in (st.by || {}))
					ok(label + ': ' + d + ' is guarded by ' + t, has(kernel, '"' + d + '" . "' + t + '"'), kernel);
				for (let d, letters in (st.first || {})) {
					let n0 = sort(map(letters, (l) => name[l]))[0];
					let t = st.cfg[filter(letters, (l) => name[l] == n0)[0]].interface;
					ok(label + ': ' + d + ' is guarded by the first by name (' + n0 + ', ' + t + ')',
						has(kernel, '"' + d + '" . "' + t + '"'), kernel);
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
	const INTENT = { run: true, gen: 'g1', bound_if: 'eth1', endpoint: { addr: '185.199.0.10', port: 443 },
		envelope: [] };
	reset();
	config({ main: MAIN });
	put_intent('pv_main', INTENT);
	PUB.publish('update');
	let ps = pubstate();
	ps.instances.main.activated_epoch = ps.epoch;
	put_pubstate(ps);
	PUB.publish('update');
	ok('activated: the engine is admitted', has(kernel, '185.199.0.10'), kernel);
	// The same source network, another tunnel.
	config({ main: { ...MAIN, interface: 'pv_two' } });
	put_intent('pv_two', INTENT);
	PUB.publish('update');
	ok('a remap to another tunnel loses the activation: the engine is not admitted', !has(kernel, '185.199.0.10') &&
		pubstate().instances.main.activated_epoch == null, pubstate().instances.main);
	ok('and the claim is published with its new tunnel', has(kernel, '"br-guest" . "pv_two"'), kernel);
	// Disabled and remapped at once while the old engine is still owned
	// under the old interface: the old guards stay.
	reset();
	config({ main: MAIN });
	PUB.publish('update');
	writefile(STATE + '/tunnels.json', sprintf('%J', { pv_main: { iface: 'pv_main', kind: 'process', state: 'active' } }));
	config({ main: { ...MAIN, enabled: '0', interface: 'pv_two' } });
	PUB.publish('update');
	ok('disabled and remapped with the old engine still owned: the old guards stay', has(kernel, '"br-guest" . "pv_main"'),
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

reset();
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PUBLISHER TESTS PASSED');
exit(fails ? 1 : 0);
