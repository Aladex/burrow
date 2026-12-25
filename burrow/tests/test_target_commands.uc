#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Every external command this package shells out to, against what the TARGET
// actually has.
//
// Why this file exists: a ubus probe was once bounded with `timeout N ubus …`
// and the suite went green, because the development machine has GNU timeout.
// Stock OpenWrt does not — not as a binary, not as a busybox applet, and the
// package declares no coreutils-timeout dependency. So on the router the
// probe failed to start, the readiness wait was skipped, and the ten-minute
// switchover the whole feature exists to remove came straight back, silently.
//
// That is the same shape as the stubbed-away timing test one level up: the
// suite stayed green while the property stopped holding, because the thing
// the test relied on exists here and not there. A stub, or a command, that is
// present on the dev machine and absent on the target is a false pass.
//
// So the target's command set is written down, with the reason each entry is
// expected to be there, and the sources are scanned against it. Adding a
// command means adding a line here and saying why the router has it — which
// is the question nobody asked about `timeout`.
//
// Run: part of tests/run.sh.

'use strict';

import { readfile, lsdir, stat, unlink } from 'fs';

let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }

const HERE = getenv('PVT_TESTS') || '.';

// ── What is scanned ──────────────────────────────────────────────────────
//
// Every ucode source the package ships: its modules (the engine drivers
// included), its programs and helpers, the rpcd object. Read off the payload
// tree rather than listed, because a list goes stale: this one once missed
// everything the process tunnels added. The floor below names files that
// must be in it, so a derivation that narrows says so by name.
function tree(rel) {
	let out = [];
	for (let n in sort(lsdir(HERE + rel) || [])) {
		let p = rel + '/' + n;
		let st = stat(HERE + p);
		if (st == null)
			continue;
		if (st.type == 'directory')
			push(out, ...tree(p));
		else
			push(out, p);
	}
	return out;
}
const SRC = [
	...filter(tree('/../files/usr/share/ucode/burrow'), (p) => match(p, /\.uc$/)),
	...tree('/../files/usr/share/rpcd/ucode'),
	...tree('/../files/usr/bin'),
	...filter(tree('/../files/usr/libexec'), (p) => p != '/../files/usr/libexec/burrow-rpcd-refresh')
];
// Its shell: the init scripts, the hotplug hook, the migration, the script
// the maintainer scripts refresh rpcd with, and the maintainer scripts in
// the Makefile.
const SH_SRC = [
	...tree('/../files/etc/init.d'),
	...tree('/../files/etc/hotplug.d'),
	...tree('/../files/etc/uci-defaults'),
	'/../files/usr/libexec/burrow-rpcd-refresh'
];
const MK_SCRIPTS = [ 'postinst', 'prerm', 'postrm' ];
const FLOOR = [
	'/../files/usr/share/ucode/burrow/apply.uc', '/../files/usr/share/ucode/burrow/process.uc',
	'/../files/usr/share/ucode/burrow/publish.uc', '/../files/usr/share/ucode/burrow/activation.uc',
	'/../files/usr/share/ucode/burrow/alloc.uc', '/../files/usr/share/ucode/burrow/engine.uc',
	'/../files/usr/share/ucode/burrow/engine/trusttunnel.uc', '/../files/usr/share/ucode/burrow/status.uc',
	'/../files/usr/share/rpcd/ucode/burrow.uc', '/../files/usr/bin/burrow-service', '/../files/usr/libexec/burrow-publish',
	'/../files/usr/share/ucode/burrow/tun.uc', '/../files/usr/libexec/burrow-tun',
	'/../files/usr/share/ucode/burrow/relay.uc',
	'/../files/usr/share/ucode/burrow/source.uc', '/../files/usr/libexec/burrow-source'
];
const SH_FLOOR = [
	'/../files/etc/init.d/burrow', '/../files/etc/init.d/burrow-tunnel', '/../files/etc/hotplug.d/iface/95-burrow',
	'/../files/etc/uci-defaults/90-burrow-migrate', '/../files/usr/libexec/burrow-rpcd-refresh'
];
{
	let gone = filter([ ...FLOOR, ...SH_FLOOR ], (f) => index([ ...SRC, ...SH_SRC ], f) < 0);
	ok('scan list: every shipped source is scanned, the process tunnels\' included' +
		(length(gone) ? ' — missed: ' + join(', ', gone) : ''), length(gone) == 0);
}

// ── The target's command set ─────────────────────────────────────────────
//
// Each entry says WHY the command is on a stock OpenWrt image. "declared"
// means the package Makefile lists the package that ships it, which is the
// only kind of guarantee this repository can give by itself.
const ALLOWED = {
	// Core system, present on every OpenWrt: ubusd is part of the base and
	// the CLI ships beside it.
	ubus: { by: 'base', why: 'base system (ubus, pulled in by rpcd)' },
	// netifd's own scripts, /sbin/ifup and /sbin/ifdown, base system.
	ifup: { by: 'base', why: 'base system (netifd)' },
	ifdown: { by: 'base', why: 'base system (netifd)' },
	// busybox provides the shell and these applets on every image.
	sh: { by: 'busybox', why: 'busybox' },
	sleep: { by: 'busybox', why: 'busybox' },
	// The liveness probe of a process tunnel: busybox's ping applet (on in
	// OpenWrt's default busybox configuration), whose -I binds to a device.
	ping: { by: 'busybox', why: 'busybox ping applet (default configuration), -I included' },
	// The recovery of a process tunnel: signals to the engine's process
	// (busybox kill) and the system log it reads auth evidence from
	// (logread, ubox, base system).
	kill: { by: 'busybox', why: 'busybox' },
	logread: { by: 'base', why: 'base system (ubox logread)' },
	// The status of a process tunnel reads the drop counter of its guard
	// table; the publisher and the activation load and read that table.
	// They cannot do without, so the package of a process provider declares
	// it (+nftables). The core does not: its own use, the source address
	// rules of the WireGuard tunnels (burrow.source), adds to what
	// firewall4 does, which depends on nftables-json; on an image without
	// firewall4 they are not loaded, and that is logged. PROVIDER_ONLY below
	// holds it to these files.
	nft: { by: 'provider', pkg: 'nftables', why: 'process tunnels: declared by a process provider package ' +
		'(+nftables); burrow.source: with firewall4, which depends on nftables-json' },
	// The core makes a process tunnel's TUN owned by the engine user
	// (burrow.tun): `ip tuntap ... user` is ip-full's, not ip-tiny's.
	// Declared by a process provider package (+ip-full).
	'ip tuntap': { by: 'provider', pkg: 'ip-full', why: 'process tunnels only: the core\'s TUN, owned ' +
		'by the engine user; declared by a process provider package (+ip-full)' },
	echo: { by: 'builtin', why: 'shell builtin' },
	// Packages this package must declare, or it can land on a router that
	// cannot run it. `pkg` is checked against the Makefile below — that check
	// is the generalisation of the `timeout` defect, which was precisely a
	// command with no package behind it.
	wg: { by: 'depends', pkg: 'wireguard-tools', why: 'wireguard-tools' },
	curl: { by: 'depends', pkg: 'curl', why: 'curl' },
	// MEASURED on the owner's router, which is why this is no longer marked
	// unverified: /usr/bin/ip is present, and busybox on that build has NO ip
	// applet. OpenWrt disables it by default because netifd uses libnl, so
	// "busybox usually has it" is false and the package has to say it needs
	// one. `ip` is the virtual that ip-tiny and ip-full both provide.
	ip: { by: 'depends', pkg: 'ip', why: 'ip-tiny/ip-full via the `ip` virtual' },
	// Shipped by this package itself.
	'/usr/bin/burrow-apply': { by: 'self', why: 'shipped by this package' },
	'/usr/bin/burrow-cache-update': { by: 'self', why: 'shipped by this package' },
	'/usr/bin/burrow-service': { by: 'self', why: 'shipped by this package' },
	'/usr/bin/burrow-uplink': { by: 'self', why: 'shipped by this package' },
	'/usr/libexec/burrow-publish': { by: 'self', why: 'shipped by this package' },
	'/usr/libexec/burrow-tun': { by: 'self', why: 'shipped by this package' },
	'/usr/libexec/burrow-source': { by: 'self', why: 'shipped by this package' },
	// The maintainer scripts refresh rpcd through it.
	'/usr/libexec/burrow-rpcd-refresh': { by: 'self', why: 'shipped by this package' },
	'/etc/init.d/burrow': { by: 'self', why: 'shipped by this package' },
	// The guards' init script: the postinst enables and starts it on an
	// upgrade that brought it.
	'/etc/init.d/burrow-tunnel': { by: 'self', why: 'shipped by this package' },
	// rpcd is reloaded by the maintainer scripts; declared (+rpcd).
	'/etc/init.d/rpcd': { by: 'depends', pkg: 'rpcd', why: 'rpcd, declared' },
	ucode: { by: 'depends', pkg: 'ucode', why: 'ucode, declared' },
	// The shell scripts' tools: busybox applets on every image (lock is
	// OpenWrt's own busybox applet, the one its user helpers take).
	cat: { by: 'busybox', why: 'busybox' },
	chgrp: { by: 'busybox', why: 'busybox' },
	chmod: { by: 'busybox', why: 'busybox' },
	cut: { by: 'busybox', why: 'busybox' },
	find: { by: 'busybox', why: 'busybox' },
	flock: { by: 'busybox', why: 'busybox' },
	grep: { by: 'busybox', why: 'busybox' },
	ln: { by: 'busybox', why: 'busybox' },
	lock: { by: 'busybox', why: 'busybox lock applet (OpenWrt)' },
	'/bin/lock': { by: 'busybox', why: 'busybox lock applet (OpenWrt)' },
	logger: { by: 'busybox', why: 'busybox' },
	ls: { by: 'busybox', why: 'busybox' },
	md5sum: { by: 'busybox', why: 'busybox' },
	mkdir: { by: 'busybox', why: 'busybox' },
	mv: { by: 'busybox', why: 'busybox' },
	rm: { by: 'busybox', why: 'busybox' },
	sed: { by: 'busybox', why: 'busybox' },
	sync: { by: 'busybox', why: 'busybox' },
	tr: { by: 'busybox', why: 'busybox' },
	uci: { by: 'base', why: 'base system (uci)' },
	touch: { by: 'busybox', why: 'busybox' },
	sort: { by: 'busybox', why: 'busybox' },
	tail: { by: 'busybox', why: 'busybox' },
	wc: { by: 'busybox', why: 'busybox' },
	// The migration runs it by name, from /usr/bin.
	'burrow-instance-owners': { by: 'self', why: 'shipped by this package' },
	// Init scripts of packages on any image that has the feature at all: if
	// odhcpd is absent there are no router advertisements to reload, and if
	// the firewall is absent there are no rules to apply. Both degrade to a
	// failed run() rather than to a wrong result, so neither is a dependency.
	'/etc/init.d/odhcpd': { by: 'optional', why: 'odhcpd; absent means nothing to reload' },
	'/etc/init.d/firewall': { by: 'optional', why: 'firewall; absent means nothing to reload' }
};
// Commands that must NOT appear, with the reason, so a regression names
// itself instead of just failing a set membership.
const FORBIDDEN = {
	timeout: 'not on stock OpenWrt: no binary, no busybox applet, and this ' +
		'package declares no coreutils-timeout. Use `ubus -t <secs>` for a ' +
		'bounded ubus call; it needs nothing installed.'
};

// ── What the sources actually invoke ─────────────────────────────────────
//
// argv[0] of every run([...]), plus every absolute path literal that looks
// like a program, plus the command-shaped words inside `sh -c` payloads
// (start of the string, or after a pipe/&&/;).
//
// The limit, stated rather than hidden: this reads string literals, so a
// command assembled at runtime from a variable is invisible to it. There are
// none today, and the shape of run([ 'name', ... ]) is what the package uses
// everywhere.
function commands_in(src) {
	let found = {};
	for (let m in match(src, /run\(\s*\[\s*'([^']+)'/g))
		found[m[1]] = true;
	// The same, bounded in time (burrow.common run_bounded).
	for (let m in match(src, /run_bounded\(\s*\[\s*'([^']+)'/g))
		found[m[1]] = true;
	// Any absolute path literal; the ones that name a program are picked out
	// afterwards, because ucode's regex dialect does not take a group of
	// alternative directory prefixes here.
	for (let m in match(src, /'(\/[A-Za-z0-9._\/-]+)'/g)) {
		let path = m[1];
		for (let dir in [ '/usr/bin/', '/usr/sbin/', '/sbin/', '/bin/', '/etc/init.d/' ])
			if (index(path, dir) == 0)
				found[path] = true;
	}
	// Inside an `sh -c` payload: the first word, and anything just after a
	// pipe. Only the literal that follows `'sh', '-c',` is read — scanning
	// every string in the file matches the first word of every log message.
	// Payloads are built by concatenation and the leading piece is the one
	// that carries the command, which is the shape this package uses.
	// A command line given to the shell whole (burrow.common exec.system)
	// starts with `exec <program>`.
	for (let m in match(src, /'exec ([a-z][a-z0-9_-]*) /g))
		found[m[1]] = true;
	// `ip` through burrow.common run_ip, or a module's own wrapper of it
	// (burrow.tun ip_ok, ip_json): `ip` with its object, the first word
	// that is not an option.
	for (let m in match(src, /(run_ip|ip_ok|ip_json)\(\s*\[([^\]]*)\]/g)) {
		found.ip = true;
		for (let w in match(m[2], /'([^']*)'/g))
			if (substr(w[1], 0, 1) != '-') {
				found['ip ' + w[1]] = true;
				break;
			}
	}
	for (let m in match(src, /'sh',\s*'-c',\s*'([^']*)'/g)) {
		let lit = m[1];
		let head = match(lit, /^\s*([a-z][a-z0-9_-]*)\s/);
		if (head)
			found[head[1]] = true;
		for (let c in match(lit, /\|\s*([a-z][a-z0-9_-]*)\s/g))
			found[c[1]] = true;
	}
	return found;
}

// The command words of a shell script: the word in command position of
// every simple command, at any depth of `$( )`, of a pipeline, a list, an
// if, a while, a for body or a case branch; the words a command is given,
// for patterns and for-lists, assignments, quoted strings and comments are
// not commands. Shell keywords and builtins, the functions the script
// defines and OpenWrt's shell libraries are left out. `ip` is recorded with
// its object too (`ip tuntap`), since what an `ip` can do depends on which
// one is installed.
//
// The same limit as above: a command named through a variable ("$i"
// start) is invisible.
const SH_SKIP = {};
for (let w in [ '[', '[[', 'test', 'local', 'return', 'exit', 'set', 'shift', 'export', 'unset', 'read', 'eval',
                'continue', 'break', 'trap', 'wait', 'cd', '.', ':', 'true', 'false', 'echo', 'printf', 'type',
                'umask', 'readonly', 'fi', 'done', '}' ])
	SH_SKIP[w] = true;
const SH_PREFIX = [ 'if', 'then', 'else', 'elif', 'while', 'until', 'do', '!', '{', 'exec', 'command' ];
// What OpenWrt's shell libraries define (/lib/functions.sh, netifd-proto.sh,
// /etc/rc.common): functions, not programs.
const SH_LIB = /^(proto_|json_|config_|procd_|init_proto$|add_protocol$|add_group_and_user$|start$|stop$)/;

// The end of the `$( )` or `$(( ))` that opens at `i` (at its `$`), and its
// inside.
function sh_group(src, i) {
	let depth = 0, j = i + 1, q = null;
	for (; j < length(src); j++) {
		let c = substr(src, j, 1);
		if (q == "'") {
			if (c == "'")
				q = null;
			continue;
		}
		if (c == '\\') {
			j++;
			continue;
		}
		if (q == '"') {
			if (c == '"')
				q = null;
			else if (c == '$' && substr(src, j + 1, 1) == '(') {
				let g = sh_group(src, j);
				j = g.end;
			}
			continue;
		}
		if (c == "'" || c == '"')
			q = c;
		else if (c == '(')
			depth++;
		else if (c == ')' && --depth == 0)
			break;
	}
	let arith = substr(src, i, 3) == '$((';
	return { end: j, inner: arith ? null : substr(src, i + 2, j - i - 2) };
}

function commands_in_sh(src, found, fns) {
	found = found || {};
	fns = { ...(fns || {}) };
	for (let m in match(src, /(^|\n)[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(\)/g))
		fns[m[2]] = true;
	// Tokens: words, with what was quoted reduced to Q, and operators.
	let toks = [], cur = null, i = 0, n = length(src);
	let flush = function() {
		if (cur != null)
			push(toks, { w: cur });
		cur = null;
	};
	while (i < n) {
		let c = substr(src, i, 1);
		if (c == '\\') {
			if (substr(src, i + 1, 1) != '\n')
				cur = (cur || '') + substr(src, i + 1, 1);
			i += 2;
			continue;
		}
		if (c == '#' && cur == null) {
			while (i < n && substr(src, i, 1) != '\n')
				i++;
			continue;
		}
		if (c == "'") {
			let e = index(substr(src, i + 1), "'");
			i += (e < 0) ? n : e + 2;
			cur = (cur || '') + 'Q';
			continue;
		}
		if (c == '"') {
			let j = i + 1;
			while (j < n && substr(src, j, 1) != '"') {
				let d = substr(src, j, 1);
				if (d == '\\')
					j++;
				else if (d == '$' && substr(src, j + 1, 1) == '(') {
					let g = sh_group(src, j);
					if (g.inner != null)
						commands_in_sh(g.inner, found, fns);
					j = g.end;
				}
				j++;
			}
			i = j + 1;
			cur = (cur || '') + 'Q';
			continue;
		}
		if (c == '$' && substr(src, i + 1, 1) == '(') {
			let g = sh_group(src, i);
			if (g.inner != null)
				commands_in_sh(g.inner, found, fns);
			i = g.end + 1;
			cur = (cur || '') + 'S';
			continue;
		}
		if (c == '`') {
			let e = index(substr(src, i + 1), '`');
			if (e >= 0)
				commands_in_sh(substr(src, i + 1, e), found, fns);
			i += (e < 0) ? n : e + 2;
			cur = (cur || '') + 'S';
			continue;
		}
		if (c == ' ' || c == '\t') {
			flush();
			i++;
			continue;
		}
		if (c == '&' && cur != null && match(cur, /[<>]$/)) {
			cur += c;
			i++;
			continue;
		}
		if (index([ ';', '&', '|', '(', ')', '\n' ], c) >= 0) {
			flush();
			let two = substr(src, i, 2);
			if (index([ ';;', '&&', '||' ], two) >= 0) {
				push(toks, { op: two });
				i += 2;
			} else {
				push(toks, { op: c });
				i++;
			}
			continue;
		}
		cur = (cur || '') + c;
		i++;
	}
	flush();

	// Command position, a case's patterns and a for's list.
	let cmdpos = true, state = 'cmd', cases = 0, ip = false;
	for (let t in toks) {
		if (t.op != null) {
			if (state == 'pattern') {
				if (t.op == ')') {
					state = 'cmd';
					cmdpos = true;
				}
				continue;
			}
			if (t.op == ';;' && cases > 0) {
				state = 'pattern';
				continue;
			}
			if (state == 'for' && t.op != ';' && t.op != '\n')
				continue;
			state = 'cmd';
			ip = false;
			if (t.op != ')')
				cmdpos = true;
			continue;
		}
		let w = t.w;
		if (state == 'pattern') {
			if (w == 'esac') {
				cases--;
				state = 'cmd';
				cmdpos = false;
			}
			continue;
		}
		if (state == 'for' || state == 'case') {
			if (state == 'case' && w == 'in') {
				state = 'pattern';
				cases++;
			}
			continue;
		}
		if (ip) {
			if (substr(w, 0, 1) != '-') {
				found['ip ' + w] = true;
				ip = false;
			}
			continue;
		}
		if (!cmdpos) {
			if (w == 'esac' && cases > 0)
				cases--;
			continue;
		}
		if (index(SH_PREFIX, w) >= 0 || match(w, /^[A-Za-z_][A-Za-z0-9_]*=/))
			continue;
		if (w == 'for') {
			state = 'for';
			continue;
		}
		if (w == 'case') {
			state = 'case';
			continue;
		}
		if (w == 'esac') {
			if (cases > 0)
				cases--;
			cmdpos = false;
			continue;
		}
		cmdpos = false;
		if (exists(SH_SKIP, w) || exists(fns, w) || match(w, SH_LIB) || match(w, /^[$QS0-9<>]/))
			continue;
		found[w] = true;
		if (w == 'ip')
			ip = true;
	}
	return found;
}

// The Makefile's maintainer scripts, as the package carries them.
let mk = readfile(HERE + '/../Makefile') || '';
function mk_script(kind) {
	let head = 'define Package/burrow/' + kind + '\n';
	let at = index(mk, head);
	if (at < 0)
		return null;
	let body = substr(mk, at + length(head));
	return replace(substr(body, 0, index(body, '\nendef')), '$$', '$$');
}

let used = {}, where = {};
function note(c, rel) {
	used[c] = (used[c] || 0) + 1;
	if (!exists(where, c))
		where[c] = [];
	if (index(where[c], rel) < 0)
		push(where[c], rel);
}
for (let rel in SRC) {
	let txt = readfile(HERE + rel);
	if (txt == null)
		continue;
	for (let c in commands_in(txt))
		note(c, rel);
}
for (let rel in SH_SRC) {
	let txt = readfile(HERE + rel);
	if (txt == null)
		continue;
	for (let c in commands_in_sh(txt))
		note(c, rel);
}
for (let k in MK_SCRIPTS) {
	let txt = mk_script(k);
	ok('scan: the Makefile has the package\'s ' + k, txt != null);
	for (let c in commands_in_sh(txt || ''))
		note(c, 'Makefile:' + k);
}
if (getenv('PVT_SHOW_COMMANDS'))
	printf('%J\n', where);

// The scan finds what it is here to find: the core's TUN, the guard table,
// and the guards' init script the postinst starts.
for (let c in [ 'ip tuntap', 'nft', '/etc/init.d/burrow-tunnel', 'chgrp', 'logger' ])
	ok('scan: finds ' + c, exists(used, c));

ok('scan: the sources were readable and do call out to programs',
	length(used) > 0);

// ── The checks ───────────────────────────────────────────────────────────

// `ip <object>` rides on the `ip` entry, except an object ip-tiny does not
// have, which needs an entry of its own saying who provides it.
const IP_FULL_ONLY = [ 'tuntap' ];
let unlisted = [];
for (let c in used) {
	let obj = match(c, /^ip (.+)$/);
	if (obj && index(IP_FULL_ONLY, obj[1]) < 0 && exists(ALLOWED, 'ip'))
		continue;
	if (!exists(ALLOWED, c))
		push(unlisted, c);
}
sort(unlisted);
ok('commands: everything the package runs is on the target\'s list' +
	(length(unlisted) ? ' — unlisted: ' + join(', ', unlisted) : ''),
	length(unlisted) == 0);

for (let c in FORBIDDEN)
	ok('commands: ' + c + ' is not used — ' + FORBIDDEN[c], !exists(used, c));

// A command that comes from a package must have that package declared, or the
// package can be installed on a router that cannot run it. This is the general
// form of the `timeout` defect: not "the dev machine has it" but "nothing says
// the target must".
let at = index(mk, 'DEPENDS:=');
let deps = (at >= 0) ? substr(mk, at) : '';
let undeclared = [];
for (let c in ALLOWED) {
	let e = ALLOWED[c];
	if (e.by != 'depends')
		continue;
	if (index(deps, '+' + e.pkg + ' ') < 0 && index(deps, '+' + e.pkg + '\n') < 0 &&
	    index(deps, '+' + e.pkg + ' \\') < 0)
		push(undeclared, c + ' (needs +' + e.pkg + ')');
}
sort(undeclared);
ok('depends: every command from a package is declared in the Makefile' +
	(length(undeclared) ? ' — undeclared: ' + join(', ', undeclared) : ''),
	length(undeclared) == 0);

// A command only process tunnels run is declared by the package of a
// process provider, not by this one: the core's Depends stay as they were,
// and a router without such a provider never runs it. So it may be found
// only where process tunnels are handled.
const PROVIDER_ONLY = {
	nft: [ '/../files/usr/share/ucode/burrow/activation.uc', '/../files/usr/share/ucode/burrow/publish.uc',
	       '/../files/usr/share/ucode/burrow/status.uc', '/../files/usr/share/ucode/burrow/source.uc' ],
	'ip tuntap': [ '/../files/usr/share/ucode/burrow/tun.uc' ]
};
for (let c in ALLOWED) {
	let e = ALLOWED[c];
	if (e.by != 'provider')
		continue;
	ok('provider: ' + c + ' (+' + e.pkg + ') is not declared by the core', index(deps, '+' + e.pkg + ' ') < 0 &&
		index(deps, '+' + e.pkg + '\n') < 0);
	let stray = filter(where[c] || [], (f) => index(PROVIDER_ONLY[c] || [], f) < 0);
	ok('provider: ' + c + ' runs only in the files that are known to' +
		(length(stray) ? ' — also in: ' + join(', ', stray) : ''), exists(PROVIDER_ONLY, c) && length(stray) == 0);
}

// The liveness probe binds its ping to the tunnel's device: busybox's ping
// applet has -I in OpenWrt's default configuration (ALLOWED.ping).
{
	let probe = readfile(HERE + '/../files/usr/share/ucode/burrow/probe.uc') || '';
	ok('ping: the probe binds it to the device with -I, which the busybox applet has',
		match(probe, /'exec ping [^']*-I %s/) != null && index(ALLOWED.ping.why, '-I') >= 0);
}

// And nothing is left marked as unverified: an entry this repository cannot
// stand behind is a question, not a manifest line.
let unverified = [];
for (let c in ALLOWED)
	if (index(ALLOWED[c].why, 'NOT verified') >= 0)
		push(unverified, c);
ok('commands: no entry is still marked unverified' +
	(length(unverified) ? ' — ' + join(', ', unverified) : ''),
	length(unverified) == 0);

// A stub is the dev machine's version of "this command exists". One for a
// command the target does not have is exactly how the timeout defect would
// have been papered over instead of found.
// A stub for a command reached by absolute path cannot be named after it,
// because PATH does not shadow an absolute path — those are relocated through
// an environment variable instead, and the stub file is named for the thing
// it stands in for.
const STUB_ALIAS = { 'odhcpd-init': '/etc/init.d/odhcpd', 'firewall-init': '/etc/init.d/firewall' };

let stubs = lsdir(HERE + '/stubs') || [];
let stray = [];
for (let s in stubs) {
	let stands_for = exists(STUB_ALIAS, s) ? STUB_ALIAS[s] : s;
	if (!exists(ALLOWED, stands_for))
		push(stray, s);
}
sort(stray);
ok('stubs: every stub stands for a command the target has' +
	(length(stray) ? ' — stray: ' + join(', ', stray) : ''),
	length(stray) == 0);

// The bound on a ubus call has to come from ubus itself, and from EVERY call:
// a wedged ubusd on an unbounded one hangs the apply, the rpcd request behind
// it and the page in front of that, with nothing on the path to stop it.
let unbounded = [];
for (let rel in SRC) {
	let txt = readfile(HERE + rel);
	if (txt == null)
		continue;
	for (let m in match(txt, /run\(\s*\[\s*'ubus',\s*'([^']*)'/g))
		if (m[1] != '-t')
			push(unbounded, rel + ": ubus '" + m[1] + "'");
}
ok('probe: every ubus call bounds itself with -t' +
	(length(unbounded) ? ' — unbounded: ' + join(', ', unbounded) : ''),
	length(unbounded) == 0);

// `ip` is declared (DEPENDS), so on a correctly built image it is there. But a
// package can be force-installed onto an image without it, or `ip` removed
// later, and every call site turned "not installed" into an ordinary negative
// answer: no IPv6 default route, no WAN MTU, no pinned routes to mirror, no
// WAN default to restore. Each of those is a plausible answer, so the failure
// was invisible — the same shape as the `timeout` defect this file was written
// for. Every `ip` call goes through run_ip(), which says so once.
let bare_ip = [];
for (let rel in SRC) {
	let txt = readfile(HERE + rel);
	if (txt == null)
		continue;
	for (let m in match(txt, /run\(\s*\[\s*'ip',\s*'([^']*)'/g))
		push(bare_ip, rel + ": ip '" + m[1] + "'");
}
ok('degrade: no call site runs `ip` through bare run()' +
	(length(bare_ip) ? ' — bare: ' + join(', ', bare_ip) : ''),
	length(bare_ip) == 0);

// And the message that reaches the user has to be actionable and singular.
// Read from the child's real stderr, not from a stubbed logger: what ships is
// what a user reads in the system log.
let uc = getenv('UCODE') || 'ucode';
let libs = getenv('PVT_UCODE_L') || '';
let out = HERE + '/.missing-ip.err';
let cmd = 'PATH=' + HERE + '/stubs ' + uc + ' ' + libs + ' -S ' +
	getenv('PVT_HELPERS') + '/missing-ip.uc >/dev/null 2>' + out;
system([ '/bin/sh', '-c', cmd ]);
let said = [];
for (let l in split(readfile(out) || '', '\n'))
	if (match(l, /`ip`|iproute|ip-tiny|ip-full/))
		push(said, l);
unlink(out);
ok('degrade: a missing `ip` is reported exactly once, not once per call — said ' +
	length(said) + ' time(s)', length(said) == 1);
ok('degrade: the report names what to install' +
	(length(said) ? ': ' + said[0] : ''),
	length(said) == 1 && match(said[0], /ip-tiny|ip-full/));

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL TARGET COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
