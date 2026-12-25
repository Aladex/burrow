#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The package metadata, CI wiring and commands this provider needs on the
// router, checked against the sources that are actually shipped.

'use strict';

import { readfile, lsdir, stat, popen } from 'fs';

const C = require('burrow.contract');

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

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const PKG = HERE + '/..';
const TREE = PKG + '/files/usr/share/ucode/burrow/provider';
const MK = readfile(PKG + '/Makefile');
const CORE_MK = readfile(PKG + '/../../burrow/Makefile');

let srcs = [ TREE + '/airvpn.uc' ];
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
walk(TREE + '/airvpn');

let texts = [], unread = [];
for (let p in srcs) {
	let t = readfile(p);
	if (t == null)
		push(unread, p);
	else
		push(texts, { name: p, text: t });
}
ok('scan: the module and its helpers are there and readable', length(unread) == 0 && length(texts) >= 1, unread);
ok('sources: nothing forbidden is loaded or called', !length(C.validate_sources(texts)), C.validate_sources(texts));

// Comments name things freely; code is what runs. The sources use line
// comments only; a URL's "://" is not one.
function code_of(text) {
	return join('\n', map(split(text, '\n'), (l) => replace(l, /(^|[^:'"])\/\/.*$/, '$1')));
}
function commands(text) {
	let code = code_of(text);
	let all = match(code, /[A-Za-z_.]*exec[A-Za-z_]*\s*\(/g) || [];
	let allowed = match(code, /ctx\.exec\s*\(\s*\[\s*'wg'\s*,\s*'pubkey'\s*\]/g) || [];
	let paths = [];
	for (let m in (match(code, /'(\/[A-Za-z0-9._\/-]+)'/g) || []))
		for (let dir in [ '/usr/bin/', '/usr/sbin/', '/sbin/', '/bin/', '/etc/init.d/', '/opt/' ])
			if (index(m[1], dir) == 0)
				push(paths, m[1]);
	return { count: length(all), allowed: length(allowed), paths: paths };
}
let bad_exec = [], programs = [];
for (let f in texts) {
	let found = commands(f.text);
	if (found.count != found.allowed)
		push(bad_exec, f.name);
	for (let p in found.paths)
		push(programs, f.name + ': ' + p);
}
ok('commands: only wg pubkey may reach ctx.exec', length(bad_exec) == 0, bad_exec);
ok('commands: no program is named by path', length(programs) == 0, programs);
ok('commands: wireguard-tools is already a core dependency', index(CORE_MK || '', 'wireguard-tools') >= 0);
{
	let good = commands("let r = ctx.exec([ 'wg', 'pubkey' ], key); // ctx.exec([ 'wg', 'genkey' ])\n");
	let wrong = commands("let r = ctx.exec([ 'wg', 'genkey' ]);\nlet p = '/usr/bin/curl';\n");
	ok('the command scan accepts wg pubkey and rejects another command and a program path',
		good.count == 1 && good.allowed == 1 && length(good.paths) == 0 &&
		wrong.count == 1 && wrong.allowed == 0 && length(wrong.paths) == 1, { good: good, wrong: wrong });
}

function field(mk, name) {
	let m = match(mk || '', regexp('(^|\n)[ \t]*' + name + ':=([^\n]*)'));
	return m ? trim(m[2]) : null;
}
ok('package: the Makefile is there', MK != null);
ok('package: burrow-airvpn, all architectures', field(MK, 'PKG_NAME') == 'burrow-airvpn' && field(MK, 'PKGARCH') == 'all',
	[ field(MK, 'PKG_NAME'), field(MK, 'PKGARCH') ]);
{
	let version = field(MK, 'PKG_VERSION');
	ok('package: its version is the current shared package version', version != null &&
		match(version, /^[0-9]+\.[0-9]+\.[0-9]+$/) != null && version == field(CORE_MK, 'PKG_VERSION'),
		[ version, field(CORE_MK, 'PKG_VERSION') ]);
}
ok('package: the first usable core is pinned', field(MK, 'CORE_MIN_VERSION') == '0.4.0', field(MK, 'CORE_MIN_VERSION'));
ok('package: DEPENDS is exactly the core', field(MK, 'DEPENDS') == '+burrow', field(MK, 'DEPENDS'));
ok('package: the versioned core constraint is exact', field(MK, 'EXTRA_DEPENDS') == 'burrow (>=$(CORE_MIN_VERSION))',
	field(MK, 'EXTRA_DEPENDS'));
ok('package: the title is the provider name and says unofficial',
	field(MK, 'TITLE') == 'AirVPN provider for burrow (unofficial)', field(MK, 'TITLE'));
for (let text in [
	'sign-in with an API key',
	'one device of the account per instance, chosen by the user',
	'devices can be added and removed from the account panel',
	'burrow never deletes a device on its own',
	'MTU 1320',
	'Port forwarding, OpenVPN, obfuscation and key rotation are not supported.',
	'Ships the LuCI plugin for luci-app-burrow; it is unused without LuCI.',
	'Unofficial; not affiliated with AirVPN.'
])
	ok('package: the description says: ' + text, index(MK || '', text) >= 0);
{
	let lines = split(MK || '', '\n'), stray = [], indesc = false;
	for (let l in lines) {
		if (match(l, /^define Package\/burrow-airvpn\/description/))
			indesc = true;
		else if (indesc && l == 'endef')
			indesc = false;
		else if (index(l, 'AirVPN') >= 0 && !indesc && !match(l, /^[ \t]*TITLE:=.*\(unofficial\)/))
			push(stray, l);
	}
	ok('package: the trademark appears only in the title and description', length(stray) == 0, stray);
}
ok('package: it installs the provider module',
	index(MK || '', './files/usr/share/ucode/burrow/provider/airvpn.uc $(1)/usr/share/ucode/burrow/provider/') >= 0);
ok('package: and every helper module',
	index(MK || '', './files/usr/share/ucode/burrow/provider/airvpn/*.uc $(1)/usr/share/ucode/burrow/provider/airvpn/') >= 0);
ok('package: and the LuCI plugin, under the web root luci-app-burrow loads plugins from',
	index(MK || '', './htdocs/luci-static/resources/burrow/provider/airvpn.js \\\n\t\t$(1)/www/luci-static/resources/burrow/provider/') >= 0);
ok('package: the plugin it installs is in the package',
	readfile(PKG + '/htdocs/luci-static/resources/burrow/provider/airvpn.js') != null);

function hook_of(mk, pkg, kind) {
	let head = sprintf('define Package/%s/%s\n', pkg, kind);
	let at = index(mk || '', head);
	if (at < 0)
		return null;
	let body = substr(mk, at + length(head));
	return substr(body, 0, index(body, '\nendef'));
}
let MULLVAD_MK = readfile(PKG + '/../mullvad/Makefile');
for (let kind in [ 'postinst', 'postrm' ]) {
	let hook = hook_of(MK, 'burrow-airvpn', kind);
	ok('package: ' + kind + ' refreshes consumers like the other providers', hook != null &&
		hook == hook_of(MULLVAD_MK, 'burrow-mullvad', kind));
}

for (let workflow in [ 'build.yml', 'feed.yml' ]) {
	let yml = readfile(PKG + '/../../.github/workflows/' + workflow) || '';
	ok(workflow + ': the package and its versioned dependency are expected',
		index(yml, 'burrow-airvpn=libc burrow>=0.4.0') >= 0);
	ok(workflow + ': the SDK gets the provider source',
		index(yml, 'cp -r "$GITHUB_WORKSPACE/providers/airvpn" package/burrow-airvpn') >= 0);
	ok(workflow + ': the package is compiled', index(yml, 'package/burrow-airvpn/compile') >= 0);
	ok(workflow + ': a stale SDK package is removed first', index(yml, 'package/burrow-airvpn') >= 0 &&
		match(yml, /rm -rf package\/burrow[^\n]*package\/burrow-airvpn/) != null);
}
{
	let postinst = readfile(PKG + '/../../burrow/tests/test_postinst.uc') || '';
	let refresh = readfile(PKG + '/../../burrow/tests/test_rpcd_refresh.uc') || '';
	ok('package lists: the install and removal hooks run with the other providers',
		index(postinst, "[ 'burrow-airvpn', 'providers/airvpn' ]") >= 0);
	ok('package lists: the rpcd transaction hooks run with the other providers',
		match(refresh, /PROVIDERS = \[[^\]]*'airvpn'/) != null);
}

// Run the release's own version check against a synthetic core and provider.
{
	let yml = readfile(PKG + '/../../.github/workflows/build.yml') || '';
	// The release job runs scripts/check-tag-version.sh, run here as it is.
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
	ok('package: the release gate refuses an older core and accepts the minimum',
		gated && release_check('0.3.2', '0.4.0') == 'bad=1' && release_check('0.4.0', '0.4.0') == 'bad=0' &&
		release_check('0.10.0', '0.4.0') == 'bad=0',
		[ release_check('0.3.2', '0.4.0'), release_check('0.4.0', '0.4.0'), release_check('0.10.0', '0.4.0') ]);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN TARGET COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
