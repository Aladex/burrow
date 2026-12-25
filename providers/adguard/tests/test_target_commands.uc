#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Every external command this provider runs, against what the router has.
// burrow/tests/test_target_commands.uc says why such a list exists: a command
// present on the development machine and absent on the router is a false
// pass.
//
// A provider never runs a command itself: it can only hand an argv to
// ctx.exec, which admits exactly the forms in burrow.contract EXEC_ALLOW.
// This provider hands it none. Its only outside world is ctx.http, and
// everything it computes (the request ids, the application id, the server
// ids, the credentials revision) is done in ucode. So the list is empty, and
// this test holds it empty: a call of ctx.exec, or a program named by path,
// appearing in the sources fails here, and with it the claim that the
// package needs nothing on the router beyond the core.
//
// Run: part of burrow/tests/run.sh, with the core's modules on the path.

'use strict';

import { readfile, lsdir, stat, popen } from 'fs';

const C = require('burrow.contract');

let fails = 0;
function ok(l, c, d) {
	if (c)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s\n', l);
		if (d != null)
			printf('       - %s\n', (type(d) == 'string') ? d : sprintf('%J', d));
	}
}

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const PKG = HERE + '/..';
const TREE = PKG + '/files/usr/share/ucode/burrow/provider';

// The shipped sources: the provider module and every helper under its
// directory, at any depth.
let srcs = [ TREE + '/adguard.uc' ];
let walk = null;
walk = function(dir) {
	for (let f in sort(lsdir(dir) || [])) {
		let p = dir + '/' + f;
		let st = stat(p);
		if (st && st.type == 'directory')
			walk(p);
		else if (match(f, /\.uc$/))
			push(srcs, p);
	}
};
walk(TREE + '/adguard');

let texts = [], unread = [];
for (let p in srcs) {
	let t = readfile(p);
	if (t == null)
		push(unread, p);
	else
		push(texts, { name: p, text: t });
}
ok('scan: the module and its helpers are there and readable', length(unread) == 0 && length(texts) >= 2,
	unread);

// Comments name things freely; code is what runs. The sources use line
// comments only; a URL's "://" is not one.
function code_of(text) {
	return join('\n', map(split(text, '\n'), (l) => replace(l, /(^|[^:'"])\/\/.*$/, '$1')));
}

let exec_calls = [], programs = [];
for (let f in texts) {
	let code = code_of(f.text);
	for (let m in (match(code, /[A-Za-z_.]*exec[A-Za-z_]*\s*\(/g) || []))
		push(exec_calls, f.name + ': ' + m[0]);
	for (let m in (match(code, /'(\/[A-Za-z0-9._\/-]+)'/g) || []))
		for (let dir in [ '/usr/bin/', '/usr/sbin/', '/sbin/', '/bin/', '/etc/init.d/', '/opt/' ])
			if (index(m[1], dir) == 0)
				push(programs, f.name + ': ' + m[1]);
}
ok('commands: the provider hands nothing to ctx.exec', length(exec_calls) == 0, exec_calls);
ok('commands: no program is named by path', length(programs) == 0, programs);
ok('sources: nothing forbidden is loaded or called (burrow.contract validate_sources)',
	!length(C.validate_sources(texts)), C.validate_sources(texts));

// Identities that must not repeat (session epochs, request ids, the
// application id) come from the kernel through ctx.random: math's generator
// is seeded from the clock alone, so two callers started in the same
// millisecond would draw alike.
let math_uses = [];
for (let f in texts) {
	let code = code_of(f.text);
	if (match(code, /from[ \t]*'math'|require\('math'\)|(^|[^A-Za-z_.])s?rand[ \t]*\(/))
		push(math_uses, f.name);
}
ok('identities: no source draws from math (rand, srand, the math module)', length(math_uses) == 0, math_uses);

// ── the package ──────────────────────────────────────────────────────────
//
// The provider runs nothing itself, but its tunnels do: the core runs the
// engine and the commands only process tunnels need, and leaves declaring
// them to the package of a process provider (burrow/tests/
// test_target_commands.uc, `by: 'provider'`). So this package declares them:
//   * trusttunnel-client: the engine the core's driver starts
//     (burrow/engine/trusttunnel.uc BINARY, under /opt/trusttunnel_client);
//   * kmod-tun: the TUN the engine runs on;
//   * ip-full: `ip tuntap ... user`, the handler's TUN owned by the engine
//     user (ip-tiny has no tuntap);
//   * nftables: `nft`, the guards' table;
// and the core in a version with process tunnels, named once in the Makefile
// (CORE_MIN_VERSION), not derived from the package's own version. The feed's
// own `trusttunnel` package runs the same client on its own terms: the two
// conflict.
const MK = readfile(PKG + '/Makefile');
const CORE_MK = readfile(PKG + '/../../burrow/Makefile');
function field(mk, name) {
	let m = match(mk || '', regexp('(^|\n)[ \t]*' + name + ':=([^\n]*)'));
	return m ? trim(m[2]) : null;
}
ok('package: the Makefile is there', MK != null);
ok('package: burrow-adguard, all architectures', field(MK, 'PKG_NAME') == 'burrow-adguard' &&
	field(MK, 'PKGARCH') == 'all', [ field(MK, 'PKG_NAME'), field(MK, 'PKGARCH') ]);
ok('package: its version is the core\'s (one release for all packages)',
	field(MK, 'PKG_VERSION') != null && field(MK, 'PKG_VERSION') == field(CORE_MK, 'PKG_VERSION'),
	[ field(MK, 'PKG_VERSION'), field(CORE_MK, 'PKG_VERSION') ]);
ok('package: DEPENDS is exactly the core, the engine and what process tunnels run',
	field(MK, 'DEPENDS') == '+burrow +trusttunnel-client +kmod-tun +ip-full +nftables', field(MK, 'DEPENDS'));
// No space inside the parentheses: the apk build of the SDK takes the word
// after the name as the whole constraint (include/package-pack.mk
// FormatDepends, as the kernel's own `kernel (=<version>)`), and with a space
// it packs `burrow>=`, which apk refuses.
// The SDK packs CONFLICTS into an opkg control file only: an apk is given
// its depends alone (include/package-pack.mk, `apk mkpkg --info depends`).
// There the conflict is a depends item, `!trusttunnel>=0`, which only
// EXTRA_DEPENDS can carry, and which wants a version.
ok('package: the core in its first version with process tunnels or later; on apk, no trusttunnel',
	field(MK, 'EXTRA_DEPENDS') == 'burrow (>=$(CORE_MIN_VERSION))$(if $(CONFIG_USE_APK),$(comma) !trusttunnel (>=0))',
	field(MK, 'EXTRA_DEPENDS'));
// <0, 0, >0 as version a is below, equal to, above version b (dotted numbers).
function vercmp(a, b) {
	let x = split(a, '.'), y = split(b, '.');
	for (let i = 0; i < length(x) || i < length(y); i++) {
		let d = int(x[i] || 0) - int(y[i] || 0);
		if (d != 0)
			return d;
	}
	return 0;
}
{
	let min = field(MK, 'CORE_MIN_VERSION');
	// 0.2.2 is the last release whose core has no process tunnels: its
	// contract refuses a process provider.
	ok('package: the core\'s minimum is a version above 0.2.2, the last release without process tunnels',
		min != null && match(min, /^[0-9]+\.[0-9]+\.[0-9]+$/) != null && vercmp(min, '0.2.2') > 0, min);
	let yml = readfile(PKG + '/../../.github/workflows/build.yml') || '';
	ok('package: the build checks that minimum in the package it builds',
		min != null && index(yml, 'burrow-adguard=libc burrow>=' + min + ' trusttunnel-client kmod-tun ip-full nftables') >= 0);
	// The release job runs scripts/check-tag-version.sh: it is run here as it
	// is, on a tree whose core is below a provider's minimum and on one whose
	// core is not.
	let script = PKG + '/../../scripts/check-tag-version.sh';
	let gated = index(yml, 'run: sh scripts/check-tag-version.sh "$GITHUB_REF_NAME"') >= 0;
	let release_check = function(core, min) {
		let sh = sprintf('d=$(mktemp -d) || exit 9\ntrap \'rm -rf "$d"\' EXIT\n' +
			'mkdir -p "$d/scripts" "$d/burrow" "$d/providers/x" "$d/luci-app-burrow" "$d/relay" && cp "%s" "$d/scripts/" || exit 9\n' +
			'for p in burrow providers/x luci-app-burrow relay; do printf "PKG_VERSION:=%s\\n" > "$d/$p/Makefile"; done\n' +
			'printf "CORE_MIN_VERSION:=%s\\n" >> "$d/providers/x/Makefile"\n' +
			'sh "$d/scripts/check-tag-version.sh" "v%s"\necho "bad=$?"\n', script, core, min, core);
		let p = popen('sh -c ' + "'" + replace(sh, /'/g, "'\\''") + "' 2>/dev/null", 'r');
		let out = p ? p.read('all') : '';
		if (p)
			p.close();
		return trim(out);
	};
	ok('package: and a release is refused with a core below a provider\'s minimum, not otherwise',
		gated && release_check('0.2.2', '0.3.0') == 'bad=1' && release_check('0.3.0', '0.3.0') == 'bad=0' &&
		release_check('0.10.0', '0.3.0') == 'bad=0', [ release_check('0.2.2', '0.3.0'), release_check('0.3.0', '0.3.0'),
		release_check('0.10.0', '0.3.0') ]);
	// The engine's feed is taken at one commit, named in full: a branch, a
	// tag or a short id could bring another client than the one the driver
	// was written against.
	let feeds = match(yml, /src-git trusttunnel [^\n']*/g) || [];
	ok('package: the build takes the engine\'s feed at a commit named in full (40 hex digits), never a branch',
		length(feeds) >= 1 && length(filter(feeds, (f) => match(f[0],
			/^src-git trusttunnel https:\/\/github\.com\/TrustTunnel\/TrustTunnelOpenWrt\.git\^[0-9a-f]{40}$/) == null)) == 0,
		feeds);
	ok('the version comparison', vercmp('0.3.0', '0.2.2') > 0 && vercmp('0.2.10', '0.2.9') > 0 &&
		vercmp('0.2.2', '0.2.2') == 0 && vercmp('0.2', '0.2.1') < 0);
}
ok('package: it conflicts with the feed\'s own trusttunnel package', field(MK, 'CONFLICTS') == 'trusttunnel',
	field(MK, 'CONFLICTS'));
ok('package: it adds no user (the engine user is the core\'s)', field(MK, 'USERID') == null, field(MK, 'USERID'));
{
	let drv = readfile(PKG + '/../../burrow/files/usr/share/ucode/burrow/engine/trusttunnel.uc') || '';
	ok('package: the engine the core starts is the one trusttunnel-client installs',
		match(drv, /const BINARY = '\/opt\/trusttunnel_client\/trusttunnel_client';/) != null);
}
// The trademark: named only in the title and the description, both saying
// the package is unofficial.
{
	let lines = split(MK || '', '\n'), stray = [], indesc = false;
	for (let l in lines) {
		if (match(l, /^define Package\/burrow-adguard\/description/))
			indesc = true;
		else if (indesc && l == 'endef')
			indesc = false;
		else if (index(l, 'AdGuard') >= 0 && !indesc && !match(l, /^[ \t]*TITLE:=.*\(unofficial\)/))
			push(stray, l);
	}
	ok('package: "AdGuard" only in the title and the description', length(stray) == 0, stray);
	ok('package: the title says unofficial', match(field(MK, 'TITLE') || '', /\(unofficial\)$/) != null,
		field(MK, 'TITLE'));
	ok('package: the description says unofficial and not affiliated',
		index(MK || '', 'Unofficial; not affiliated with AdGuard Software Ltd.') >= 0);
}
ok('package: it installs the module and every helper',
	index(MK || '', './files/usr/share/ucode/burrow/provider/adguard.uc $(1)/usr/share/ucode/burrow/provider/') >= 0 &&
	index(MK || '', './files/usr/share/ucode/burrow/provider/adguard/*.uc $(1)/usr/share/ucode/burrow/provider/adguard/') >= 0);
ok('package: and the LuCI plugin, under the web root luci-app-burrow loads plugins from',
	index(MK || '', './htdocs/luci-static/resources/burrow/provider/adguard.js \\\n\t\t$(1)/www/luci-static/resources/burrow/provider/') >= 0);

// The scan itself bites: an exec call and a path are seen when present.
let probe = code_of("let r = ctx.exec([ 'openssl', 'genpkey' ]); // ctx.exec in a comment\nlet p = '/usr/bin/curl';\n");
ok('the scan finds an exec call and a program path in code, not in a comment',
	length(match(probe, /[A-Za-z_.]*exec[A-Za-z_]*\s*\(/g) || []) == 1 &&
	length(match(probe, /'(\/usr\/bin\/[a-z]+)'/g) || []) == 1);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROVIDER TARGET COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
