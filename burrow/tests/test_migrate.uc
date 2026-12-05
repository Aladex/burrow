#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The uci-defaults migration script, driven offline. The real `uci` binary is
// not available in the test environment (and must not touch the host's
// /etc/config anyway), so the script runs against a stand-in `uci` written
// here that keeps a flat key=value database, plus BURROW_CONFIG_DIR to
// relocate the config file the script creates.
//
// `burrow-instance-owners` gets a stand-in too, but of a different kind: a
// wrapper that runs the REAL shipped script through the interpreter with the
// module search path an installed package gets for free. The migration asks
// that program which interface each instance owns, and the whole point is
// that the answer comes from the backend reading its own config — so the
// wrapper must not be allowed to answer in its place. The config it reads is
// the mock cursor's, seeded from BURROW_MOCK_UCI below.

'use strict';

import { readfile, writefile, unlink, mkdir, rmdir, chmod } from 'fs';
import { cursor } from 'uci';
const _cmn = require('burrow.common');

let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }
function eq(l, g, w) { ok(l, sprintf('%J', g) == sprintf('%J', w)); }

const statedir = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';
const workdir = statedir + '/migrate';
const bindir = workdir + '/bin';
const confdir = workdir + '/config';
const db = workdir + '/uci.db';
// The same config again, in the shape the ucode uci mock seeds itself from —
// the migration asks the backend to read it, and the backend reads through a
// cursor, not through the CLI.
const mockdb = workdir + '/uci.json';
const script = MIGRATE;      // supplied by run.sh

mkdir(workdir);
mkdir(bindir);
mkdir(confdir);

// A stand-in for the uci CLI that stages until a commit and can refuse a
// chosen write (helpers/fake-uci.sh).
writefile(bindir + '/uci', readfile(getenv('PVT_HELPERS') + '/fake-uci.sh'));
chmod(bindir + '/uci', 0o755);

// The ucode cursor's view of the configuration, derived from the SAME flat
// database the `uci` CLI stand-in reads — one fixture, both sides, so a test
// cannot accidentally describe two different routers. The script changes
// that database as it goes, so the view is rebuilt from it every time the
// helper runs, by the program below: the committed file with the staged
// changes on top, as a fresh libuci cursor loads the saved deltas.
//
// `over` replaces individual options with values the flat format cannot
// carry, and that is the whole point of it: on a real router `uci get` and the
// ucode cursor do not always hand back the same thing. A value with a newline
// in it prints as two lines through the CLI and arrives whole at the cursor; a
// one-item list prints as a bare word and arrives as an array. Those are the
// cases where a shell-marshalled answer and the runtime's own answer part
// company, so the fixture has to be able to state them. An override stands
// for the value the fixture started with: once the script has written that
// option, the view shows what it wrote.
const overfile = workdir + '/over.json';
const origdb = workdir + '/uci.orig';
const conv_src = bindir + '/mockcfg.uc';
writefile(conv_src, "'use strict';\n" +
"import { readfile, writefile } from 'fs';\n" +
"function flat(text) {\n" +
"	let out = {};\n" +
"	for (let line in split(text || '', '\\n')) {\n" +
"		let i = index(line, '=');\n" +
"		if (i > 0)\n" +
"			out[substr(line, 0, i)] = substr(line, i + 1);\n" +
"	}\n" +
"	return out;\n" +
"}\n" +
"function section_key(name) {\n" +
"	let m = match(name, /^@([A-Za-z0-9_]+)\\[([0-9]+)\\]$/);\n" +
"	return m ? [ 'anon_' + m[1] + '_' + m[2], true ] : [ name, false ];\n" +
"}\n" +
"let staged = readfile(getenv('FAKE_UCI_DB') + '.stage');\n" +
"let db = flat((staged != null) ? staged : readfile(getenv('FAKE_UCI_DB')));\n" +
"let orig = flat(readfile(getenv('MIGRATE_ORIG')));\n" +
"let over = json(readfile(getenv('MIGRATE_OVER')) || '{}') || {};\n" +
"let cfg = {};\n" +
"for (let k, v in db) {\n" +
"	let m = match(k, /^([a-z]+)\\.([^.]+)$/);\n" +
"	if (!m)\n" +
"		continue;\n" +
"	let sk = section_key(m[2]);\n" +
"	if (!cfg[m[1]])\n" +
"		cfg[m[1]] = {};\n" +
"	cfg[m[1]][sk[0]] = { '.type': v, '.name': sk[0], '.anonymous': sk[1] };\n" +
"}\n" +
"for (let k, v in db) {\n" +
"	let m = match(k, /^([a-z]+)\\.([^.]+)\\.([^.]+)$/);\n" +
"	if (!m)\n" +
"		continue;\n" +
"	let sk = section_key(m[2]);\n" +
"	if (cfg[m[1]] && cfg[m[1]][sk[0]])\n" +
"		cfg[m[1]][sk[0]][m[3]] = v;\n" +
"}\n" +
"for (let sec, opts in over)\n" +
"	for (let o, v in opts) {\n" +
"		let key = 'burrow.' + sec + '.' + o;\n" +
"		if (cfg.burrow && cfg.burrow[sec] && db[key] == orig[key])\n" +
"			cfg.burrow[sec][o] = v;\n" +
"	}\n" +
"for (let c in [ 'burrow', 'network', 'firewall', 'dhcp' ])\n" +
"	if (!cfg[c])\n" +
"		cfg[c] = {};\n" +
"writefile(getenv('BURROW_MOCK_UCI'), sprintf('%J', cfg));\n");

const UCODE_RUN = (getenv('UCODE') || 'ucode') + ' ' + (getenv('PVT_UCODE_L') || '');

// The shipped ownership program, run through the built interpreter with the
// -L flags the dev build needs to find /usr/share/ucode/burrow. On a router
// it is on PATH and those modules are on the default search path, so `owners`
// there is this same script with neither wrapper nor flags. Before it runs,
// the cursor's view is rebuilt from the database the script has been editing.
// The `--` is explained in test_uninstall.uc removal().
const owners_bin = bindir + '/burrow-instance-owners';
const owners_src = replace(script, /etc\/uci-defaults\/[^\/]+$/,
	'usr/bin/burrow-instance-owners');
const owners_real = '#!/bin/sh\n' +
	'[ -n "$FAKE_UCI_DB" ] && { ' + UCODE_RUN + ' -S ' + conv_src + ' || exit 1; }\n' +
	'exec ' + UCODE_RUN + ' -S -- ' + owners_src + ' "$@"\n';
writefile(owners_bin, owners_real);
chmod(owners_bin, 0o755);

// The script as it is shipped, with the core's TUN helper moved to a
// recorder beside the fake uci; `ubus` is a recorder too (its exit status
// from `ubus_rc`). Each records its arguments, and burrow-tun also what the
// committed configuration says of the interfaces at that moment.
const calls = workdir + '/calls';
const script_run = workdir + '/90-burrow-migrate';
writefile(script_run, replace(readfile(script), '/usr/libexec/burrow-tun', bindir + '/burrow-tun'));
writefile(bindir + '/ubus', '#!/bin/sh\necho "ubus $*" >> "$MIGRATE_CALLS"\nexit "${MIGRATE_UBUS_RC:-0}"\n');
writefile(bindir + '/burrow-tun', '#!/bin/sh\necho "burrow-tun $* $(grep \'^network\\.[^.]*\\.proto=\' "$FAKE_UCI_DB" | ' +
	'tr \'\\n\' \' \')" >> "$MIGRATE_CALLS"\n');
chmod(bindir + '/ubus', 0o755);
chmod(bindir + '/burrow-tun', 0o755);
let ubus_rc = 0;
function calls_made() {
	return filter(split(readfile(calls) || '', '\n'), (l) => l != '');
}

// Run the migration once against the given starting database. `refuse` is
// the fake uci's list of writes that fail (helpers/fake-uci.sh).
function migrate(lines, over, refuse) {
	unlink(calls);
	unlink(db + '.stage');
	unlink(db + '.commits');
	writefile(db, lines);
	writefile(origdb, lines);
	writefile(overfile, sprintf('%J', over || {}));
	let env = [ 'env', 'PATH=' + bindir + ':' + (getenv('PATH') || '/bin:/usr/bin'),
		'FAKE_UCI_DB=' + db, 'BURROW_CONFIG_DIR=' + confdir,
		'BURROW_MOCK_UCI=' + mockdb, 'MIGRATE_OVER=' + overfile, 'MIGRATE_ORIG=' + origdb,
		'FAKE_UCI_REFUSE=' + (refuse || ''), 'MIGRATE_CALLS=' + calls, 'MIGRATE_UBUS_RC=' + ubus_rc ];
	_cmn.run([ ...env, 'sh', '-c', UCODE_RUN + ' -S ' + conv_src ]);
	let r = _cmn.run([ ...env, 'sh', script_run ]);
	let out = {};
	for (let line in split(readfile(db) || '', '\n')) {
		let i = index(line, '=');
		if (i > 0)
			out[substr(line, 0, i)] = substr(line, i + 1);
	}
	out['.code'] = r.code;
	return out;
}

// The schema stamp, where the script reads it: `globals`, or before v4 the
// instance `main`.
function stamp(s) {
	return s['burrow.globals.config_version'] || s['burrow.main.config_version'];
}

// ── a config from before the option existed ──────────────────────────────
{
	let s = migrate('burrow.main=instance\nburrow.main.enabled=1\nburrow.main.block_ipv6=1\n');
	eq('the script succeeds', s['.code'], 0);
	eq('block_ipv6=1 becomes ipv6_mode=block', s['burrow.main.ipv6_mode'], 'block');
	ok('and the old key is removed', s['burrow.main.block_ipv6'] == null);
	eq('the schema version is bumped', stamp(s), '4');
}

// block_ipv6='0' meant "leave IPv6 alone", which is the new 'off' — NOT the
// new default. Mapping it to 'block' would start blocking traffic on a router
// that deliberately had IPv6 running.
{
	let s = migrate('burrow.main=instance\nburrow.main.enabled=1\nburrow.main.block_ipv6=0\n');
	eq('block_ipv6=0 becomes ipv6_mode=off', s['burrow.main.ipv6_mode'], 'off');
	ok('and the old key is removed', s['burrow.main.block_ipv6'] == null);
}

// ── every instance is migrated, not just 'main' ──────────────────────────
{
	let s = migrate('burrow.main=instance\nburrow.main.enabled=1\nburrow.main.block_ipv6=1\n' +
		'burrow.media=instance\nburrow.media.block_ipv6=0\n' +
		'burrow.globals=globals\n');
	eq('main is migrated', s['burrow.main.ipv6_mode'], 'block');
	eq('and so is a second instance', s['burrow.media.ipv6_mode'], 'off');
	ok('the globals section is left alone', s['burrow.globals.ipv6_mode'] == null);
}

// ── nothing to convert ───────────────────────────────────────────────────
{
	let s = migrate('burrow.main=instance\nburrow.main.enabled=1\n');
	ok('a config without the old key gets no ipv6_mode', s['burrow.main.ipv6_mode'] == null);
	eq('but is still stamped', stamp(s), '4');
}

// ── idempotence: running twice must not undo the second run's settings ───
{
	let s = migrate('burrow.main=instance\nburrow.main.enabled=1\nburrow.main.block_ipv6=1\n');
	// Second pass over the already-migrated database, with the user having
	// since chosen 'auto'. A migration that re-fires would push it back to
	// 'block' and silently turn IPv6 off again.
	let again = migrate('burrow.main=instance\nburrow.main.enabled=1\nburrow.main.config_version=2\n' +
		'burrow.main.ipv6_mode=auto\n');
	eq('a migrated config is left alone', again['burrow.main.ipv6_mode'], 'auto');
	eq('and keeps its version', stamp(again), '4');
}

// An explicit ipv6_mode always wins over the boolean it replaced, even when
// the version stamp says the migration has not run yet.
{
	let s = migrate('burrow.main=instance\nburrow.main.enabled=1\nburrow.main.block_ipv6=1\n' +
		'burrow.main.ipv6_mode=auto\n');
	eq('an existing ipv6_mode is not overwritten', s['burrow.main.ipv6_mode'], 'auto');
	ok('but the stale boolean is still cleaned up', s['burrow.main.block_ipv6'] == null);
}

// ── v3: netifd rules left behind by an instance that is no longer there ──
//
// Until the fix in burrow.routing, switching an instance off in LuCI kept
// its IPv6 prohibit: a persistent `rule6 in lan prohibit priority 21000`
// stamped with an interface that no longer existed. Nothing reconciles an
// instance that is disabled, so that rule stayed across reboots and refused
// every IPv6 packet from the LAN before the kernel reached the ISP default
// route. The router this was found on had to be cleared by hand. The fix
// stops new ones appearing; this step clears the ones already out there.
//
// The judgement is ownership, not shape: a stamped rule whose
// `burrow_iface` names no instance's interface has no owner left to
// reconcile it, so it goes. Anything else is left exactly alone.

// A netifd rule section in the flat stand-in database.
function rule(cfgtype, idx, opts) {
	let out = 'network.@' + cfgtype + '[' + idx + ']=' + cfgtype + '\n';
	for (let k in opts)
		out += 'network.@' + cfgtype + '[' + idx + '].' + k + '=' + opts[k] + '\n';
	return out;
}
// Every key still under network.@<type>[<idx>], so a half-deleted section
// (the type line gone, the options left) is visible rather than passing.
function sect(s, cfgtype, idx) {
	let pre = 'network.@' + cfgtype + '[' + idx + ']', out = [];
	for (let k in s)
		if (k == pre || substr(k, 0, length(pre) + 1) == (pre + '.'))
			push(out, k);
	sort(out);
	return out;
}

{
	// The owner's router, reproduced: instance 'main' on pv_home is alive,
	// 'ournet' was deleted, and its prohibit is still sitting there.
	let s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		'burrow.main.config_version=2\n' +
		rule('rule6', 0, { 'in': 'lan', lookup: '101', priority: '20000',
			burrow_managed: '1', burrow_role: 'steer_v6_lookup',
			burrow_iface: 'pv_home' }) +
		rule('rule6', 1, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_v6',
			burrow_iface: 'pv_ournet' }));
	eq('v3: the orphaned prohibit is gone, options and all',
		sect(s, 'rule6', 1), []);
	eq('v3: the live instance keeps its rule',
		s['network.@rule6[0].burrow_iface'], 'pv_home');
	eq('v3: and the schema version is bumped', stamp(s), '4');
}

{
	// The IPv4 half is stamped the same way and orphans the same way; a
	// migration that only knew about rule6 would leave a kill switch behind.
	let s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		rule('rule', 0, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_ks',
			burrow_iface: 'pv_gone' }));
	eq('v3: an orphaned IPv4 rule goes too', sect(s, 'rule', 0), []);
}

{
	// Not ours: no stamp, same shape. Removing it would delete a rule the user
	// wrote, which is the one thing this module never does.
	let s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit', priority: '21000' }));
	eq('v3: an unstamped rule of the same shape is left alone',
		s['network.@rule6[0].priority'], '21000');

	// Named after a dead interface but NOT stamped. The stamp is the module's
	// only claim of ownership — "only stamped objects are ever modified or
	// removed" is what lets this package be trusted with a user's network
	// config — so the name alone is not enough to take a section away.
	s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_iface: 'pv_gone' }));
	eq('v3: an unstamped rule is not ours to delete, whatever it names',
		s['network.@rule6[0].burrow_iface'], 'pv_gone');

	// Stamped but with no interface recorded: there is nothing to tell
	// ownership by, and guessing would risk deleting a live rule.
	s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1' }));
	eq('v3: a stamped rule naming no interface is left alone',
		s['network.@rule6[0].burrow_managed'], '1');
}

{
	// An instance with no `interface` option owns the default name. Reading
	// the option alone would declare every such install orphaned and delete
	// the rules of a working tunnel.
	let s = migrate('burrow.main=instance\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'burrow' }));
	eq('v3: the default interface name counts as a live owner',
		s['network.@rule6[0].burrow_iface'], 'burrow');
}

{
	// A second instance is an owner too, disabled or not: `enabled=0` is a
	// state the enforcement now reconciles, not a reason to reach in here.
	let s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		'burrow.media=instance\nburrow.media.interface=pv_media\n' +
		'burrow.media.enabled=0\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_media' }));
	eq('v3: a disabled instance still owns its rules',
		s['network.@rule6[0].burrow_iface'], 'pv_media');
}

{
	// Several orphans at once. uci renumbers the anonymous sections after a
	// delete, so walking indices forward while deleting skips one and then
	// deletes a section that was never examined — here it would leave an
	// orphan standing and take the live rule with it.
	let s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_a' }) +
		rule('rule6', 1, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_b' }) +
		rule('rule6', 2, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_c' }) +
		rule('rule6', 3, { 'in': 'lan', lookup: '101',
			burrow_managed: '1', burrow_iface: 'pv_home' }));
	eq('v3: every orphan goes', [ ...sect(s, 'rule6', 1), ...sect(s, 'rule6', 2),
		...sect(s, 'rule6', 3) ], []);
	eq('v3: and the one live rule is the only survivor',
		s['network.@rule6[0].burrow_iface'], 'pv_home');
}

{
	// Idempotence, and the step never fires again: a rule created after the
	// migration belongs to whatever is running now, and re-running must not
	// reach for it.
	let s = migrate('burrow.main=instance\nburrow.main.interface=pv_home\n' +
		'burrow.main.config_version=3\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_stale' }));
	eq('v3: an already-migrated config is not swept again',
		s['network.@rule6[0].burrow_iface'], 'pv_stale');
	eq('v3: and keeps its version', stamp(s), '4');
}

{
	// A config with no network rules at all must still bump cleanly rather
	// than trip over an empty listing.
	let s = migrate('burrow.main=instance\n');
	eq('v3: nothing to sweep is not an error', s['.code'], 0);
	eq('v3: the version is bumped anyway', stamp(s), '4');
}

// ── v3: whose interface is it — the backend's answer, not a shell copy ───
//
// Every stamped object carries the NORMALIZED interface name: load_settings()
// runs the raw option through validate_interface and falls back to the
// default when it is rejected. The migration decides what is an orphan by
// that name, so if it derived the name itself the two would be one edit to
// validate_interface away from disagreeing — and on the day they disagreed,
// a still-enabled instance would have every stamped rule swept, the IPv6
// prohibit this whole change exists to get right included. A migration that
// ships to close a leak must not be able to open one.
//
// So the migration asks burrow.common, and these checks ask the same
// module, and then require the two to agree. They are not a list of names
// anybody has to keep current: move a name across validate_interface and the
// expectation moves with it, because both sides are computed, not written
// down.

// What the backend itself calls this instance's interface — the authority
// every stamped object is tagged with, and the one the migration has to match.
function owned_interface(raw) {
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance' } } };
	if (raw != null)
		global.MOCK_UCI.burrow.main.interface = raw;
	return _cmn.load_settings(cursor(), 'main').interface;
}

// Raw option values on both sides of validate_interface today. `null` is the
// option being absent, which is its own path through load_settings.
const RAW_IFACES = [ null, 'burrow', 'pv_home', 'a', 'A1_b2', 'abcdefghijklmno',
	'bad-name', 'dot.name', 'has space', 'abcdefghijklmnop', 'né', 'pv/home' ];

for (let raw in RAW_IFACES) {
	// An option the backend does not honour (absent, or refused) is what
	// left `main` on `burrow` before v4, and the migration writes that name
	// down for it before it asks who owns what: the expectation is the
	// backend's answer for the value the instance ends up with.
	let owned = owned_interface(raw);
	if (owned != raw)
		owned = owned_interface('burrow');
	let cfg = 'burrow.main=instance\nburrow.main.enabled=1\n' +
		((raw != null) ? ('burrow.main.interface=' + raw + '\n') : '');
	let shown = sprintf('%J', raw);

	// The live instance's own guard, stamped the way the enforcement stamps it.
	let s = migrate(cfg +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_v6',
			burrow_iface: owned }));
	eq('v3: interface ' + shown + ' keeps the leak guard of its live instance',
		s['network.@rule6[0].burrow_iface'], owned);

	// And the other direction, so the agreement is not bought by keeping
	// everything: a name the backend does NOT own is still an orphan. Only
	// meaningful where normalization actually moved the name.
	if (raw != null && raw != owned) {
		let s2 = migrate(cfg +
			rule('rule6', 0, { 'in': 'lan', action: 'prohibit', priority: '21000',
				burrow_managed: '1', burrow_role: 'steer_v6',
				burrow_iface: raw }));
		eq('v3: interface ' + shown + ' does not make the raw name an owner',
			sect(s2, 'rule6', 0), []);
	}
}

{
	// The case, spelled out on its own: an enabled instance whose
	// interface option validate_interface rejects. Its rules are stamped
	// 'burrow', and a shell copy that read the raw option would call every
	// one of them an orphan.
	let s = migrate(
		'burrow.main=instance\nburrow.main.enabled=1\n' +
		'burrow.main.interface=bad-name\n' +
		rule('rule6', 0, { 'in': 'lan', lookup: '101', priority: '20000',
			burrow_managed: '1', burrow_role: 'steer_v6_lookup',
			burrow_iface: 'burrow' }) +
		rule('rule6', 1, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_v6',
			burrow_iface: 'burrow' }) +
		rule('rule', 0, { 'in': 'lan', lookup: '101', priority: '20000',
			burrow_managed: '1', burrow_role: 'steer_lookup',
			burrow_iface: 'burrow' }));
	eq('v3: a rejected interface name keeps the v6 lookup',
		s['network.@rule6[0].burrow_iface'], 'burrow');
	eq('v3: a rejected interface name keeps the v6 prohibit',
		s['network.@rule6[1].burrow_iface'], 'burrow');
	eq('v3: a rejected interface name keeps the IPv4 rule',
		s['network.@rule[0].burrow_iface'], 'burrow');
}

{
	// The sweep must not run on a guess. If the interpreter is missing, or the
	// module will not load, the answer is not "no instance owns anything" —
	// that reading deletes every stamped rule on the router. The step is
	// skipped and the stamp left alone, so the next boot tries again.
	let saved = readfile(owners_bin);
	writefile(owners_bin, '#!/bin/sh\nexit 1\n');
	chmod(owners_bin, 0o755);
	let s = migrate(
		'burrow.main=instance\nburrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_gone' }));
	eq('v3: an unanswerable ownership question deletes nothing',
		s['network.@rule6[0].burrow_iface'], 'pv_gone');
	ok('v3: and the step is left un-stamped so it runs again',
		int(stamp(s) || 0) < 3);
	writefile(owners_bin, saved);
	chmod(owners_bin, 0o755);
}

// ── v3: the question must reach the backend unflattened ─────────────────
//
// The migration no longer has its own COPY of the ownership rule. That is only half the guarantee: a single definition answering a
// question that arrived mangled gives a single wrong answer. The values here
// are ones where `uci get` on the command line and the ucode cursor genuinely
// disagree about what is stored, so any transport that serializes the option
// through the shell re-introduces the duplicated-rule defect from the other end —
// with the same consequence, a live instance's IPv6 prohibit swept as an
// orphan.
//
// The fix is for nothing to be serialized: the helper reads the config
// itself, through the same cursor the runtime uses.
{
	// UCI permits a newline inside a value. The cursor hands the whole string
	// to validate_interface, which refuses it, so the instance owns the
	// default name and its objects are stamped 'burrow'. Anything that
	// splits the CLI's output on newlines sees 'pv_home' instead.
	let s = migrate(
		'burrow.main=instance\nburrow.main.enabled=1\n' +
		'burrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_v6',
			burrow_iface: 'burrow' }),
		{ main: { interface: 'pv_home\njunk' } });
	eq('v3: a newline inside the interface value does not orphan the live guard',
		s['network.@rule6[0].burrow_iface'], 'burrow');

	// ...and the name the split would have produced is not an owner either.
	let s2 = migrate(
		'burrow.main=instance\nburrow.main.enabled=1\n' +
		'burrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_home' }),
		{ main: { interface: 'pv_home\njunk' } });
	eq('v3: and the first line of that value owns nothing',
		sect(s2, 'rule6', 0), []);
}

{
	// A one-item list. `uci get` prints the bare word; the cursor returns an
	// array, which validate_interface refuses because it is not a string — so
	// again the instance owns the default name.
	let s = migrate(
		'burrow.main=instance\nburrow.main.enabled=1\n' +
		'burrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_v6',
			burrow_iface: 'burrow' }),
		{ main: { interface: [ 'pv_home' ] } });
	eq('v3: a one-item list does not orphan the live guard',
		s['network.@rule6[0].burrow_iface'], 'burrow');

	let s2 = migrate(
		'burrow.main=instance\nburrow.main.enabled=1\n' +
		'burrow.main.interface=pv_home\n' +
		rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
			burrow_managed: '1', burrow_iface: 'pv_home' }),
		{ main: { interface: [ 'pv_home' ] } });
	eq('v3: and the list item owns nothing',
		sect(s2, 'rule6', 0), []);
}

// ── v3: the answer is trusted only when it is clean AND complete ────────
//
// The sweep deletes things, so "I could not find out who owns these" and "no
// one owns these" must never be the same answer. A non-empty reply is not
// enough on its own: a helper can fail after printing, print half its
// instances, or have something else land on its stdout.

// Replace the ownership program on the script's PATH for one run.
function with_owners(body, fn) {
	writefile(owners_bin, body);
	chmod(owners_bin, 0o755);
	let r = fn();
	writefile(owners_bin, owners_real);
	chmod(owners_bin, 0o755);
	return r;
}

// One live instance, one rule belonging to nobody. When the answer is
// trustworthy the rule goes; in every case below it must not.
const SWEEP_CFG = 'burrow.main=instance\nburrow.main.interface=pv_home\n';
const SWEEP_RULE = { 'in': 'lan', action: 'prohibit',
	burrow_managed: '1', burrow_iface: 'pv_gone' };

function sweep_run() {
	return migrate(SWEEP_CFG + rule('rule6', 0, SWEEP_RULE));
}

{
	// A helper that fails AFTER printing something plausible. Reading only the
	// text and ignoring the status is how a partial run gets trusted.
	let s = with_owners('#!/bin/sh\necho pv_home\nexit 1\n', sweep_run);
	eq('v3: a helper that prints an answer and then fails is not believed',
		s['network.@rule6[0].burrow_iface'], 'pv_gone');
	ok('v3: and the step stays un-stamped after a failed helper',
		int(stamp(s) || 0) < 3);
}

{
	// Fewer answers than instances: the run stopped part way, and the
	// instances it never reached would have their objects swept.
	let s = with_owners('#!/bin/sh\necho pv_home\n',
		function() {
			return migrate(
				'burrow.main=instance\nburrow.main.interface=pv_home\n' +
				'burrow.media=instance\nburrow.media.interface=pv_media\n' +
				rule('rule6', 0, SWEEP_RULE));
		});
	eq('v3: fewer answers than instances is not a complete answer',
		s['network.@rule6[0].burrow_iface'], 'pv_gone');
	ok('v3: and that leaves the step un-stamped too',
		int(stamp(s) || 0) < 3);
}

{
	// More lines than instances: something other than the answer reached
	// stdout, so the list cannot be read as the set of owners.
	let s = with_owners('#!/bin/sh\necho pv_home\necho pv_gone\n', sweep_run);
	eq('v3: an extra line on stdout is not a new owner',
		s['network.@rule6[0].burrow_iface'], 'pv_gone');
	ok('v3: and the step stays un-stamped',
		int(stamp(s) || 0) < 3);
}

{
	// Output that is not a name at all. A helper that exits 0 having printed a
	// diagnostic — a loader warning, a deprecation notice — has still not told
	// anyone who owns anything. Counting lines rather than NAMES makes that
	// one answer for one instance, and the sweep then runs with a list whose
	// only member is a sentence: every stamped object on the router is an
	// orphan by that list, which is the worst outcome this step can have.
	let s = with_owners('#!/bin/sh\necho "warning: could not open the config"\n',
		sweep_run);
	eq('v3: a diagnostic is not an owner',
		s['network.@rule6[0].burrow_iface'], 'pv_gone');
	ok('v3: and a run that produced no name leaves the step un-stamped',
		int(stamp(s) || 0) < 3);

	// A diagnostic ALONGSIDE the real answer is refused too, and that is a
	// deliberate tightening: it used to be filtered out by matching each line
	// against the name rule, which meant this script held a second copy of
	// that rule, agreeing with validate_interface today and drifting silently
	// the day the validator widened. The frame replaces it. Nothing but the
	// helper writes to this stdout — its warnings go to stderr, which the
	// caller discards — so an extra line means something is wrong with the
	// run, and skipping is the answer that deletes nothing.
	let s2 = with_owners('#!/bin/sh\necho "warning: deprecated"\necho pv_home\n' +
		'echo "# owners 1"\n', sweep_run);
	eq('v3: an extra line breaks the frame even beside a complete answer',
		s2['network.@rule6[0].burrow_iface'], 'pv_gone');
	ok('v3: and that leaves the step un-stamped',
		int(stamp(s2) || 0) < 3);

	// A frame that claims more than it delivered: the run stopped after the
	// names it did print, and the ones it never reached would be swept.
	let s3 = with_owners('#!/bin/sh\necho pv_home\necho "# owners 2"\n', sweep_run);
	eq('v3: a frame claiming more names than it delivered is not believed',
		s3['network.@rule6[0].burrow_iface'], 'pv_gone');

	// A sentinel that is not last: something was written after the answer.
	let s4 = with_owners('#!/bin/sh\necho pv_home\necho "# owners 1"\necho oops\n',
		sweep_run);
	eq('v3: output after the frame is not believed either',
		s4['network.@rule6[0].burrow_iface'], 'pv_gone');

	// The sentinel in the wrong place. Looking for it ANYWHERE rather than
	// requiring it last still lines the counts up here, and `sed '$d'` then
	// strips a NAME instead of the sentinel: the list would carry the
	// sentinel text as if it were an owner, and the instance whose name was
	// stripped would have its objects swept.
	let s6 = with_owners('#!/bin/sh\necho "# owners 2"\necho pv_home\necho pv_media\n',
		function() {
			return migrate(
				'burrow.main=instance\nburrow.main.interface=pv_home\n' +
				'burrow.media=instance\nburrow.media.interface=pv_media\n' +
				rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
					burrow_managed: '1', burrow_iface: 'pv_media' }));
		});
	eq('v3: a frame that is not last does not sweep pv_media as an orphan',
		s6['network.@rule6[0].burrow_iface'], 'pv_media');
	ok('v3: and leaves the step un-stamped',
		int(stamp(s6) || 0) < 3);

	// And a frame with no sentinel at all — the shape every pre-frame helper
	// would have produced.
	let s5 = with_owners('#!/bin/sh\necho pv_home\n', sweep_run);
	eq('v3: an unframed answer is not believed',
		s5['network.@rule6[0].burrow_iface'], 'pv_gone');
}

{
	// The producer's half of the contract. The migration verifies a frame; the
	// helper has to emit one, and nothing else asserts that it does.
	migrate('burrow.main=instance\nburrow.main.interface=pv_home\n' +
		'burrow.media=instance\nburrow.media.interface=pv_media\n');
	let r = _cmn.run([ 'env', 'BURROW_MOCK_UCI=' + mockdb, owners_bin ]);
	eq('the owners helper succeeds', r.code, 0);
	eq('and frames its answer: the names, then the count',
		r.stdout, 'pv_home\npv_media\n# owners 2\n');
}

{
	// The control: the real helper, one instance, one answer — the sweep runs.
	let s = sweep_run();
	eq('v3: a clean and complete answer does let the sweep run',
		sect(s, 'rule6', 0), []);
	eq('v3: and stamps the step', stamp(s), '4');
}

// ── v4: no instance is special ───────────────────────────────────────────
//
// The shared options and the stamp move to `globals`, and the `main` every
// install used to get is removed while it is still that placeholder: no
// account, no unfinished change of account, not enabled — and nothing owned
// outside its section, as the backend reports it.

// Every key of section `sec` still in the result.
function keys_of(s, sec) {
	let pre = 'burrow.' + sec, out = [];
	for (let k in s)
		if (k == pre || substr(k, 0, length(pre) + 1) == (pre + '.'))
			push(out, k);
	return sort(out);
}

// The owner's router as it runs today: a disabled, account-less `main` with
// the stamp, and `globals` holding cache_dir.
const OWNER = 'burrow.globals=globals\nburrow.globals.cache_dir=/srv/burrow\n' +
	'burrow.main=instance\nburrow.main.account=\nburrow.main.enabled=0\n' +
	'burrow.main.interface=burrow\nburrow.main.auto_routing=1\nburrow.main.ipv6_mode=block\n' +
	'burrow.main.cache_dir=\nburrow.main.cache_refresh_interval=7200\nburrow.main.config_version=3\n';

{
	let s = migrate(OWNER);
	eq('v4: the script succeeds', s['.code'], 0);
	eq('v4: the placeholder main is deleted, options and all', keys_of(s, 'main'), []);
	eq('v4: globals keeps its own cache_dir', s['burrow.globals.cache_dir'], '/srv/burrow');
	eq('v4: and gets the refresh period main held', s['burrow.globals.cache_refresh_interval'], '7200');
	eq('v4: the stamp is in globals', s['burrow.globals.config_version'], '4');

	// Run again on what the first run left: nothing changes.
	let lines = '';
	for (let k in sort(keys(s)))
		if (k != '.code')
			lines += k + '=' + s[k] + '\n';
	let again = migrate(lines);
	delete s['.code'];
	delete again['.code'];
	eq('v4: a second run changes nothing', again, s);
}

{
	// globals has a value of its own: it wins, and main's copy goes anyway.
	let s = migrate('burrow.globals=globals\nburrow.globals.cache_dir=/a\n' +
		'burrow.main=instance\nburrow.main.account=proton1\nburrow.main.interface=pv_home\n' +
		'burrow.main.cache_dir=/b\nburrow.main.config_version=3\n' +
		'burrow.proton1=account\nburrow.proton1.provider=proton\n');
	eq('v4: a value globals already has is not overwritten', s['burrow.globals.cache_dir'], '/a');
	ok('v4: and main no longer carries it', s['burrow.main.cache_dir'] == null);
	ok('v4: nor the stamp', s['burrow.main.config_version'] == null);
	eq('v4: a main with an account stays, an ordinary instance', s['burrow.main'], 'instance');
	eq('v4: with the interface it had', s['burrow.main.interface'], 'pv_home');
}

{
	// No globals at all: it is created, and the stamp lands there.
	let s = migrate('burrow.main=instance\nburrow.main.enabled=0\nburrow.main.interface=burrow\n' +
		'burrow.main.cache_dir=/c\nburrow.main.config_version=3\n');
	eq('v4: a missing globals is created', s['burrow.globals'], 'globals');
	eq('v4: with the shared option main held', s['burrow.globals.cache_dir'], '/c');
	eq('v4: and the stamp', s['burrow.globals.config_version'], '4');
	eq('v4: the placeholder goes', keys_of(s, 'main'), []);
}

{
	// Not the placeholder: enabled, or in the middle of a change of account.
	let s = migrate('burrow.globals=globals\nburrow.main=instance\nburrow.main.enabled=1\n' +
		'burrow.main.interface=burrow\nburrow.main.config_version=3\n');
	eq('v4: an enabled main without an account stays', s['burrow.main'], 'instance');
	s = migrate('burrow.globals=globals\nburrow.main=instance\nburrow.main.enabled=0\n' +
		'burrow.main.account_pending=proton1\nburrow.main.interface=burrow\nburrow.main.config_version=3\n');
	eq('v4: a main with a change of account under way stays', s['burrow.main'], 'instance');
}

// A placeholder that owns something keeps its section: removing it would
// leave that object with nothing that knows about it.
const PLACEHOLDER = 'burrow.globals=globals\nburrow.main=instance\nburrow.main.enabled=0\n' +
	'burrow.main.interface=burrow\nburrow.main.config_version=3\n';
{
	let s = migrate(PLACEHOLDER + 'network.burrow=interface\nnetwork.burrow.proto=wireguard\n' +
		'network.burrow.vpn_type=burrow\n');
	eq('v4: a placeholder with its WireGuard interface is kept', s['burrow.main'], 'instance');
	eq('v4: and still stamped done', s['burrow.globals.config_version'], '4');

	s = migrate(PLACEHOLDER + 'network.burrow=interface\nnetwork.burrow.proto=static\n');
	eq('v4: a network section of that name that is not ours owns nothing', keys_of(s, 'main'), []);

	s = migrate(PLACEHOLDER + 'network.@wireguard_burrow[0]=wireguard_burrow\n');
	eq('v4: a placeholder with a peer section is kept', s['burrow.main'], 'instance');

	s = migrate(PLACEHOLDER + rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
		burrow_managed: '1', burrow_iface: 'burrow' }));
	eq('v4: a placeholder with a stamped rule is kept', s['burrow.main'], 'instance');

	s = migrate(PLACEHOLDER + rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
		burrow_managed: '1', burrow_iface: 'pv_other' }));
	eq('v4: a stamped rule of another interface is not the placeholder\'s', keys_of(s, 'main'), []);

	s = migrate(PLACEHOLDER + 'network.lan=interface\nnetwork.lan.burrow_managed_v6=burrow\n');
	eq('v4: a placeholder that claimed a network\'s IPv6 is kept', s['burrow.main'], 'instance');
}

// Everything the routing enforcement stamps for an instance, written by the
// enforcement itself rather than by hand: a placeholder `main` on `burrow`
// that once steered a network with IPv6 through the tunnel, a kill switch and
// its IPv6 block. Each stamped section on its own must keep it, whichever
// marker that section carries.
function enforced_stamps() {
	global.MOCK_UBUS = {};
	global.MOCK_UCI = { burrow: {}, network: {
		globals: { '.type': 'globals', ula_prefix: 'fd7a:1b2c:3d4e::/48' },
		burrow: { '.type': 'interface', proto: 'wireguard', burrow_ipv6: '1' },
		media: { '.type': 'interface', proto: 'static', ipaddr: '10.9.1.1', netmask: '255.255.255.0',
			device: 'br-media' },
		dev_media: { '.type': 'device', name: 'br-media', type: 'bridge', ipv6: '0' }
	}, firewall: {
		zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
		zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] },
		zmedia: { '.type': 'zone', name: 'media', network: [ 'media' ] }
	}, dhcp: {
		media: { '.type': 'dhcp', interface: 'media', ra: 'disabled', dhcpv6: 'disabled' }
	} };
	let before = sprintf('%J', global.MOCK_UCI);
	require('burrow.routing').enforce(cursor(), { name: 'main', interface: 'burrow', routing_table: '101',
		auto_routing: false, killswitch: true, ipv6_mode: 'auto', vpn_dns: 'off',
		source_networks: [ 'media' ], enabled: true });
	let was = json(before), out = [];
	for (let conf in [ 'network', 'firewall', 'dhcp' ])
		for (let name, sec in global.MOCK_UCI[conf]) {
			if (conf == 'network' && name == 'burrow')
				continue;
			// Only what the enforcement wrote or stamped.
			if (sprintf('%J', sec) == sprintf('%J', (was[conf] || {})[name]))
				continue;
			let lines = conf + '.' + name + '=' + sec['.type'] + '\n';
			for (let k, v in sec)
				if (substr(k, 0, 1) != '.')
					lines += conf + '.' + name + '.' + k + '=' + ((type(v) == 'array') ? join(' ', v) : v) + '\n';
			push(out, { what: conf + '.' + name, lines: lines,
				v6: index(lines, '.burrow_managed_v6=burrow') >= 0 });
		}
	return out;
}

{
	let stamps = enforced_stamps();
	ok('v4: the enforcement wrote sections that name their owner', length(stamps) >= 4);
	ok('v4: among them the IPv6 claims on the steered network', length(filter(stamps, (x) => x.v6)) >= 2);
	for (let st in stamps) {
		let s = migrate(PLACEHOLDER + st.lines);
		eq('v4: a placeholder that owns ' + st.what + ' (as the enforcement wrote it) is kept',
			s['burrow.main'], 'instance');
	}
}

{
	// A routing table this package registered for it.
	const rt = getenv('BURROW_RT_TABLES');
	let saved = readfile(rt);
	writefile(rt, '255\tlocal\n254\tmain\n200\tburrow # burrow_managed\n');
	let s = migrate(PLACEHOLDER);
	eq('v4: a placeholder with a registered routing table is kept', s['burrow.main'], 'instance');
	writefile(rt, '255\tlocal\n200\tburrow\n');
	s = migrate(PLACEHOLDER);
	eq('v4: a table line the user wrote is not ours', keys_of(s, 'main'), []);
	// A registry that is there but cannot be read could name a table of it:
	// not knowing is not "nothing owned".
	unlink(rt);
	mkdir(rt);
	s = migrate(PLACEHOLDER);
	eq('v4: a routing-table registry that cannot be read keeps it', s['burrow.main'], 'instance');
	rmdir(rt);
	if (saved != null)
		writefile(rt, saved);
	else
		unlink(rt);
}

{
	// A registration still recorded for it holds a device slot at the provider.
	const store = statedir + '/registrations.json';
	let saved = readfile(store);
	writefile(store, sprintf('%J', { main: { provider: 'local', account: 'local1',
		registration: { public_key: 'x' } } }));
	let s = migrate(PLACEHOLDER);
	eq('v4: a placeholder with a registration is kept', s['burrow.main'], 'instance');
	writefile(store, 'not json');
	s = migrate(PLACEHOLDER);
	eq('v4: a registration store that cannot be read keeps it too', s['burrow.main'], 'instance');
	if (saved != null)
		writefile(store, saved);
	else
		unlink(store);
}

{
	// The helper's answer is trusted only when it is clean and complete.
	let s = with_owners('#!/bin/sh\nexit 1\n', function() { return migrate(PLACEHOLDER); });
	eq('v4: a helper that fails keeps the placeholder', s['burrow.main'], 'instance');
	s = with_owners('#!/bin/sh\necho "# owned 0"\nexit 1\n', function() { return migrate(PLACEHOLDER); });
	eq('v4: "nothing owned" from a run that failed is not believed', s['burrow.main'], 'instance');
	s = with_owners('#!/bin/sh\necho warning\necho "# owned 0"\n', function() { return migrate(PLACEHOLDER); });
	eq('v4: an extra line breaks the frame', s['burrow.main'], 'instance');
	s = with_owners('#!/bin/sh\necho "# owned"\n', function() { return migrate(PLACEHOLDER); });
	eq('v4: a frame without a count is not believed', s['burrow.main'], 'instance');
	s = with_owners('#!/bin/sh\necho "# owned 0"\n', function() { return migrate(PLACEHOLDER); });
	eq('v4: the control: a clean "# owned 0" deletes it', keys_of(s, 'main'), []);
}

{
	// The producer's half: what the real helper prints.
	migrate(PLACEHOLDER + 'network.burrow=interface\nnetwork.burrow.vpn_type=burrow\n' +
		rule('rule6', 0, { burrow_managed: '1', burrow_iface: 'burrow' }));
	let env = [ 'env', 'BURROW_MOCK_UCI=' + mockdb ];
	let r = _cmn.run([ ...env, owners_bin, '--owned', 'main' ]);
	eq('the helper lists what main owns, then the count', [ r.code, r.stdout ],
		[ 0, 'network.burrow\nnetwork.anon_rule6_0\n# owned 2\n' ]);
	r = _cmn.run([ ...env, owners_bin, '--owned', 'nope' ]);
	ok('and refuses a name that is not an instance', r.code != 0);
	r = _cmn.run([ ...env, owners_bin, '--interface', 'main' ]);
	eq('--interface prints the owned interface', [ r.code, r.stdout ], [ 0, 'burrow\n' ]);
}

{
	// The interface a kept main owns stays the one it had. Before v4 an
	// absent or refused option meant `burrow`; the default is pv_<name> now.
	let base = 'burrow.globals=globals\nburrow.main=instance\nburrow.main.account=proton1\n' +
		'burrow.proton1=account\nburrow.proton1.provider=proton\nburrow.main.config_version=3\n';
	let s = migrate(base);
	eq('v4: a kept main without an interface option keeps burrow', s['burrow.main.interface'], 'burrow');
	s = migrate(base + 'burrow.main.interface=bad-name\n');
	eq('v4: so does one whose option is refused', s['burrow.main.interface'], 'burrow');
	s = migrate(base + 'burrow.main.interface=pv_home\n', { main: { interface: 'pv_home\njunk' } });
	eq('v4: and one whose value the CLI cannot even show whole', s['burrow.main.interface'], 'burrow');
	s = migrate(base + 'burrow.main.interface=pv_home\n');
	eq('v4: an honoured option is left as it is', s['burrow.main.interface'], 'pv_home');
	s = migrate('burrow.globals=globals\nburrow.globals.config_version=4\nburrow.main=instance\n' +
		'burrow.main.account=proton1\n');
	ok('v4: a config already at v4 is not touched', s['burrow.main.interface'] == null);
}

{
	// v3 skipped means v4 waits: the stamp may not jump past a sweep that is
	// still owed, and the placeholder stays until it has run.
	let s = with_owners('#!/bin/sh\nexit 1\n', function() {
		return migrate('burrow.main=instance\nburrow.main.interface=pv_home\nburrow.main.config_version=2\n');
	});
	ok('v4: does not run while v3 is owed', int(stamp(s) || 0) < 3 && s['burrow.main'] == 'instance');
}

{
	// A config with no instance at all, from before v3: everything stamped
	// with an interface is an orphan, and the sweep may say so.
	let s = migrate('burrow.globals=globals\n' + rule('rule6', 0, { 'in': 'lan', action: 'prohibit',
		burrow_managed: '1', burrow_iface: 'pv_gone' }));
	eq('v3: with no instance the orphaned rule goes', sect(s, 'rule6', 0), []);
	eq('v4: and the config ends at v4', stamp(s), '4');
	ok('v4: no instance is created', length(filter(keys(s), (k) => s[k] == 'instance')) == 0);
}

// ── v4: a write that fails loses nothing ───────────────────────────────
//
// Every write the migration makes is checked. One that fails gives back what
// was staged and fails the script, so uci-defaults keeps it and the next
// boot runs it again: nothing is taken from `main` before its value is
// safely in `globals`, the placeholder is never weighed on an interface pin
// that did not land, and the stamp is written only with the work it records.

// Whether the saved deltas hold nothing the files do not: every package
// committed or reverted. The line order is the stand-in's, not the data.
function staged_nothing() {
	let a = split(readfile(db + '.stage') || readfile(db) || '', '\n'), b = split(readfile(db) || '', '\n');
	return sprintf('%J', sort(a)) == sprintf('%J', sort(b));
}

// What a router keeps when the run gives up: the database as it started.
function unchanged(s, lines) {
	let want = {};
	for (let line in split(lines, '\n')) {
		let i = index(line, '=');
		if (i > 0)
			want[substr(line, 0, i)] = substr(line, i + 1);
	}
	let got = {};
	for (let k, v in s)
		if (k != '.code')
			got[k] = v;
	return sprintf('%J', got) == sprintf('%J', want);
}

// The owner's router with the cache on a disk of its own, kept on main.
const DISK = 'burrow.globals=globals\n' +
	'burrow.main=instance\nburrow.main.enabled=0\nburrow.main.interface=burrow\n' +
	'burrow.main.cache_dir=/mnt/sda2\nburrow.main.config_version=3\n';
// A placeholder that names no interface and owns `burrow`, key and all.
const OWNS = 'burrow.globals=globals\nburrow.main=instance\nburrow.main.enabled=0\n' +
	'burrow.main.config_version=3\n' +
	'network.burrow=interface\nnetwork.burrow.proto=wireguard\nnetwork.burrow.vpn_type=burrow\n';

for (let c in [
	[ DISK, 'set:burrow.globals.cache_dir', 'the shared option cannot be written to globals' ],
	[ DISK, 'commit#1', 'the shared option cannot be committed to globals' ],
	[ DISK, 'delete:burrow.main.cache_dir', 'main\'s copy cannot be removed' ],
	[ DISK, 'delete:burrow.main', 'the placeholder cannot be removed' ],
	[ DISK, 'set:burrow.globals.config_version', 'the stamp cannot be written' ],
	[ DISK, 'commit#2', 'the last commit fails' ],
	[ OWNS, 'set:burrow.main.interface', 'the interface pin cannot be written' ],
	[ OWNS, 'commit#1', 'the interface pin cannot be committed' ],
	[ 'burrow.main=instance\nburrow.main.account=proton1\nburrow.main.config_version=3\n',
	  'set:burrow.globals', 'globals cannot be created' ]
]) {
	let s = migrate(c[0], null, c[1]);
	ok('v4: when ' + c[2] + ' the script fails', s['.code'] != 0);
	// Nothing is left staged: on a router a pending change is committed by
	// whatever commits next.
	ok('v4: when ' + c[2] + ' nothing is left staged', staged_nothing());
	if (c[0] == DISK && c[1] != 'set:burrow.globals.cache_dir' && c[1] != 'commit#1')
		// Past the first commit the value is in globals already; main keeps
		// its own, and everything else.
		ok('v4: when ' + c[2] + ' main keeps everything and the stamp stays',
			s['burrow.main.cache_dir'] == '/mnt/sda2' && s['burrow.main'] == 'instance' &&
			stamp(s) == '3' && s['burrow.globals.cache_dir'] == '/mnt/sda2');
	else
		ok('v4: when ' + c[2] + ' the config is left as it was', unchanged(s, c[0]));
	// The next boot, with the write working again, finishes the job.
	let lines = '';
	for (let k in sort(keys(s)))
		if (k != '.code')
			lines += k + '=' + s[k] + '\n';
	let again = migrate(lines);
	ok('v4: and after ' + c[2] + ' the next run finishes', again['.code'] == 0 && stamp(again) == '4');
}

{
	// The pin and the ownership answer: a placeholder owning `burrow` whose pin
	// failed is never weighed on pv_main, so its key is not orphaned.
	let s = migrate(OWNS, null, 'set:burrow.main.interface');
	eq('v4: a failed pin keeps the placeholder that owns burrow', s['burrow.main'], 'instance');
	s = migrate(OWNS);
	eq('v4: the control: with the pin it is kept for what it owns', [ s['burrow.main'],
		s['burrow.main.interface'], stamp(s) ], [ 'instance', 'burrow', '4' ]);
	s = migrate(DISK);
	eq('v4: the control: the cache moves and the placeholder goes', [ s['burrow.globals.cache_dir'],
		keys_of(s, 'main'), stamp(s) ], [ '/mnt/sda2', [], '4' ]);
}

// ── durable across a reboot ──────────────────────────────────────────────
//
// uci commits per package, and what is not committed lives in the saved
// deltas on tmpfs. The sweep changes `network`; it has to be committed before
// the stamp in `burrow` says it was done, or a reboot brings the orphan back
// with nothing left to retry it.
{
	const ORPHAN = 'burrow.main=instance\nburrow.main.interface=pv_home\nburrow.main.enabled=1\n' +
		'burrow.main.config_version=2\n' +
		rule('rule6', 0, { 'in': 'lan', lookup: '101', burrow_managed: '1', burrow_iface: 'pv_home' }) +
		rule('rule6', 1, { 'in': 'lan', action: 'prohibit', priority: '21000',
			burrow_managed: '1', burrow_role: 'steer_v6', burrow_iface: 'pv_ournet' });
	let s = migrate(ORPHAN);
	ok('reboot: the run succeeds', s['.code'] == 0);
	ok('reboot: and leaves nothing staged in any package', staged_nothing());
	// The reboot: the saved deltas are gone, the files are what is left.
	unlink(db + '.stage');
	eq('reboot: the orphaned prohibit stays gone', sect(s, 'rule6', 1), []);
	eq('reboot: the live rule stays', s['network.@rule6[0].burrow_iface'], 'pv_home');
	eq('reboot: at v4', stamp(s), '4');

	// The network commit refused: the step is not done, and says so.
	s = migrate(ORPHAN, null, 'commit:network');
	ok('reboot: a refused network commit fails the run', s['.code'] != 0);
	ok('reboot: and leaves nothing staged', staged_nothing());
	eq('reboot: the orphan is still there to be swept', s['network.@rule6[1].burrow_iface'], 'pv_ournet');
	ok('reboot: and the stamp did not move past the sweep', int(stamp(s) || 0) < 3);
	let lines = '';
	for (let k in sort(keys(s)))
		if (k != '.code')
			lines += k + '=' + s[k] + '\n';
	let again = migrate(lines);
	ok('reboot: the next run sweeps it and finishes',
		again['.code'] == 0 && length(sect(again, 'rule6', 1)) == 0 && stamp(again) == '4');
}

// ── the shipped config ───────────────────────────────────────────────────
{
	let path = replace(script, /etc\/uci-defaults\/[^\/]+$/, 'etc/config/burrow');
	let sections = [], opts = {};
	for (let line in split(readfile(path), '\n')) {
		let m = match(line, /^config ([a-z]+) '([^']+)'$/);
		if (m)
			push(sections, m[1] + ' ' + m[2]);
		m = match(line, /^\toption ([a-z_]+) '([^']*)'$/);
		if (m)
			opts[m[1]] = m[2];
	}
	eq('a fresh install ships globals and no instance', sections, [ 'globals globals' ]);
	let latest = 0;
	for (let m in match(readfile(script), /config_version=([0-9]+)/g))
		if (int(m[1]) > latest)
			latest = int(m[1]);
	eq('stamped with the latest schema version', opts.config_version, '' + latest);
	let lines = 'burrow.globals=globals\n';
	for (let k, v in opts)
		lines += 'burrow.globals.' + k + '=' + v + '\n';
	let s = migrate(lines);
	delete s['.code'];
	let want = {};
	for (let line in split(lines, '\n')) {
		let i = index(line, '=');
		if (i > 0)
			want[substr(line, 0, i)] = substr(line, i + 1);
	}
	eq('and the migration leaves it exactly as shipped', s, want);
}

unlink(db);
unlink(db + '.stage');
unlink(db + '.commits');
unlink(mockdb);
unlink(origdb);
unlink(overfile);
// ── a process tunnel's interface an older build wrote ────────────────────
// `proto burrowtun` needed a protocol handler netifd loads only when it
// starts. It becomes `proto none` on the TUN of its name, which netifd has
// built in; on a running router netifd re-reads its configuration (a
// reload, not a restart) and the core puts the TUN's address, rule and
// route back at once.
{
	const OLD = 'burrow.globals=globals\nburrow.globals.config_version=4\n' +
		'network.lan=interface\nnetwork.lan.proto=static\nnetwork.lan.device=br-lan\n' +
		'network.wg0=interface\nnetwork.wg0.proto=wireguard\n' +
		'network.off=interface\nnetwork.off.proto=none\n' +
		'network.pv_main=interface\nnetwork.pv_main.proto=burrowtun\nnetwork.pv_main.vpn_type=burrow\n' +
		'network.pv_main.addresses=172.16.219.2/32\nnetwork.pv_main.ip4table=pv_main\nnetwork.pv_main.mtu=1280\n' +
		'network.pv_main.auto=1\n' +
		'network.ep=burrowtun_pv_main\nnetwork.ep.interface=pv_main\nnetwork.ep.endpoint_host=192.0.2.10\n' +
		'network.pv_two=interface\nnetwork.pv_two.proto=burrowtun\nnetwork.pv_two.auto=0\n';
	ubus_rc = 0;
	let s = migrate(OLD);
	eq('burrowtun: the script succeeds', s['.code'], 0);
	ok('burrowtun: becomes proto none on the TUN of its name, marked as a process tunnel\'s, IPv6 off by netifd',
		s['network.pv_main.proto'] == 'none' && s['network.pv_main.device'] == 'pv_main' &&
		s['network.pv_main.burrow_tunnel'] == 'process' && s['network.pv_main.ipv6'] == '0' &&
		s['network.pv_two.ipv6'] == '0' && s['network.pv_two.proto'] == 'none' &&
		s['network.pv_two.device'] == 'pv_two' && s['network.pv_two.burrow_tunnel'] == 'process');
	ok('burrowtun: its other options stay as they are', s['network.pv_main.addresses'] == '172.16.219.2/32' &&
		s['network.pv_main.ip4table'] == 'pv_main' && s['network.pv_main.mtu'] == '1280' &&
		s['network.pv_main.auto'] == '1' && s['network.pv_main.vpn_type'] == 'burrow' && s['network.pv_two.auto'] == '0' &&
		s['network.ep'] == 'burrowtun_pv_main' && s['network.ep.endpoint_host'] == '192.0.2.10');
	ok('burrowtun: no other interface is touched', s['network.lan.proto'] == 'static' && s['network.lan.device'] == 'br-lan' &&
		s['network.wg0.proto'] == 'wireguard' && s['network.off.proto'] == 'none' && s['network.off.device'] == null &&
		s['network.off.burrow_tunnel'] == null && s['network.lan.burrow_tunnel'] == null && s['network.off.ipv6'] == null);
	let c = calls_made();
	ok('burrowtun: netifd re-reads its configuration once (a reload, no restart), then the core makes the TUNs',
		length(c) == 2 && c[0] == 'ubus -t 10 call network reload' && index(c[1], 'burrow-tun boot') == 0, c);
	ok('burrowtun: and the migration is committed before either', length(c) == 2 &&
		index(c[1], 'network.pv_main.proto=none') >= 0 && index(c[1], 'burrowtun') < 0, c);
	let again = migrate(join('\n', map(filter(keys(s), (k) => k != '.code'), (k) => k + '=' + s[k])) + '\n');
	ok('burrowtun: a second run changes nothing and asks nothing of netifd', again['.code'] == 0 &&
		again['network.pv_main.proto'] == 'none' && !length(calls_made()), calls_made());

	ubus_rc = 1;
	s = migrate(OLD);
	ok('burrowtun: at boot (netifd not running yet): migrated, and the TUNs left to the guards\' init script',
		s['.code'] == 0 && s['network.pv_main.proto'] == 'none' && length(calls_made()) == 1 &&
		index(calls_made()[0], 'ubus') == 0, calls_made());
	ubus_rc = 0;

	s = migrate('burrow.globals=globals\nburrow.globals.config_version=4\n' +
		'network.wg0=interface\nnetwork.wg0.proto=wireguard\n');
	ok('burrowtun: a router without one: nothing asked of netifd', s['.code'] == 0 && !length(calls_made()), calls_made());

	s = migrate(OLD, null, 'set:network.pv_main.device');
	ok('burrowtun: a write that fails: the script fails, the interface stays as it was, nothing asked of netifd',
		s['.code'] != 0 && s['network.pv_main.proto'] == 'burrowtun' && s['network.pv_main.device'] == null &&
		!length(calls_made()), [ s, calls_made() ]);
	s = migrate(OLD, null, 'commit:network');
	ok('burrowtun: a commit that fails: the same', s['.code'] != 0 && s['network.pv_main.proto'] == 'burrowtun' &&
		!length(calls_made()), [ s, calls_made() ]);
}

unlink(conv_src);
unlink(bindir + '/uci');
unlink(owners_bin);
unlink(bindir + '/ubus');
unlink(bindir + '/burrow-tun');
unlink(script_run);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL MIGRATION TESTS PASSED');
exit(fails ? 1 : 0);
