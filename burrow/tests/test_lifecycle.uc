#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The core package's life on a router: install, upgrade, boot and removal,
// each run the way the package manager runs it.
//
// The scripts are the Makefile's own text. The package manager around them
// is OpenWrt's: the wrappers include/package-pack.mk writes (opkg on 24.10,
// apk on 25.12 and snapshot), with default_postinst, default_prerm and the
// user helpers of each release unchanged (fixtures/openwrt). The init
// script of the guards is the real one, run through a stand-in of
// /etc/rc.common, and its publication is the real burrow-publish. Every
// system path is moved into a scratch root; what the scripts ask of the
// service, rpcd, nft, ubus, netifd and the system log is recorded there.
//
// - The package declares its engine user (USERID burrowtun:burrowtun): the
//   package manager adds the user and its group, dynamic ids, before the
//   package's own postinst and before the guards' init script first runs.
//   One that is already there is kept as it is.
// - An upgrade from release 0.2.2, which had no guards' init script, leaves
//   it enabled: no package manager enables an init script on an upgrade, and
//   apk does not even start one that is not enabled. It is started before
//   the service is. On a router with WireGuard instances only its
//   publication does nothing: no nft, no procd, no state, no log, nothing
//   asked of netifd.
// - At boot the engine user is added again when it is missing (a backup from
//   before the install restored over /etc/passwd), from the package's own
//   metadata, before the TUN device is granted to its group; the grant comes
//   before the publication. When it is there nothing is written.
// - The removal takes back what the package added: the engine user and its
//   group, the guards' run directory and the package's private directory,
//   besides /etc/burrow. Only once the prerm's removal went through: a prerm
//   that fails leaves everything for the retry. Never on an upgrade.
// - At boot, once the guards are published (and only then), the core makes
//   the TUN of every enabled process instance (burrow-tun boot), owned by
//   the user the package manager added, before netifd runs; after an
//   upgrade the same TUN is taken as it is. On a WireGuard-only router it
//   asks nothing of `ip`.
// - Every shipped file has an install rule, and the CI syntax checks list
//   the guards' init script, the publisher and the TUN helper.
//
// Run: part of tests/run.sh.

'use strict';

import { readfile, writefile, mkdir, popen, chmod, unlink, stat, lstat, lsdir, symlink } from 'fs';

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
function q(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
}
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p ? p.read('all') : '';
	if (p)
		p.close();
	return o;
}
function lines(text) {
	return filter(split(text || '', '\n'), (l) => l != '');
}
function same(a, b) {
	return sprintf('%J', a) == sprintf('%J', b);
}
// `text` with each pair's first string replaced by its second, all at once:
// a replacement is never itself searched again (the scratch root is under
// /tmp, and so are paths that are moved into it).
function relocate(text, pairs) {
	let parts = [ text ];
	for (let i = 0; i < length(pairs); i++) {
		let next = [];
		for (let p in parts) {
			if (type(p) != 'string') {
				push(next, p);
				continue;
			}
			let bits = split(p, pairs[i][0]);
			for (let j = 0; j < length(bits); j++) {
				if (j > 0)
					push(next, i);
				push(next, bits[j]);
			}
		}
		parts = next;
	}
	return join('', map(parts, (p) => (type(p) == 'string') ? p : pairs[p][1]));
}

const HERE = getenv('PVT_TESTS');
const PKG = HERE + '/..';
const REPO = PKG + '/..';
const FILES = PKG + '/files';
const FIXTURES = HERE + '/fixtures/openwrt';
const RUN = getenv('BURROW_RUN_DIR') + '/lifecycle';
const UCODE = getenv('UCODE') || 'ucode';
const MK = readfile(PKG + '/Makefile') || '';

sh('rm -rf ' + q(RUN));
mkdir(RUN);

// ── the Makefile ──────────────────────────────────────────────────────────

function define_of(name) {
	let head = 'define ' + name + '\n';
	let at = index(MK, head);
	if (at < 0)
		return null;
	let body = substr(MK, at + length(head));
	return substr(body, 0, index(body, '\nendef'));
}
// A script as the package carries it: make's `$$` is the shell's `$`.
function script_of(kind) {
	let b = define_of('Package/burrow/' + kind);
	return (b != null) ? replace(b, '$$', '$$') : null;
}
const PKGDEF = define_of('Package/burrow') || '';
let um = match(PKGDEF, /\n[ \t]*USERID[ \t]*:=[ \t]*([^\n]*)/);
const USERID = um ? trim(um[1]) : '';
ok('the package declares its engine user and group, with dynamic ids (USERID)', USERID == 'burrowtun:burrowtun',
	USERID);
// The SDK reads USERID into its package metadata (scripts/metadata.pm) and
// stops the whole build on a spec it does not take: every user and group is
// `name` (a dynamic id) or `name=<id>`; nothing else, `name=` included.
ok('USERID is a spec the SDK takes: user and group are each `name` or `name=<id>`',
	length(USERID) > 0 && !length(filter(split(USERID, /[ :]/), (x) => !match(x, /^[a-z_][a-z0-9_-]*\$?(=[0-9]+)?$/))),
	USERID);

// Every file under files/ is installed: named by an install rule, or
// matched by one's glob in its directory.
{
	let missing = [];
	for (let f in lines(sh('cd ' + q(FILES) + ' && find . -type f | sort'))) {
		let rel = substr(f, 2);
		let dir = replace(rel, /\/[^\/]*$/, '');
		let ext = match(rel, /(\.[a-z]+)$/);
		if (index(MK, './files/' + rel) >= 0 || (ext && index(MK, './files/' + dir + '/*' + ext[1]) >= 0))
			continue;
		push(missing, rel);
	}
	ok('every file under files/ has an install rule', !length(missing), missing);
}

// The CI syntax checks: the shell set has the guards' init script, the
// ucode set the publisher, the TUN helper and the engine driver.
{
	let shell = lines(sh('cd ' + q(REPO) + ' && sh burrow/list-sources.sh shell'));
	let uc = lines(sh('cd ' + q(REPO) + ' && sh burrow/list-sources.sh ucode'));
	ok('list-sources: the shell set has the guards\' init script',
		index(shell, 'burrow/files/etc/init.d/burrow-tunnel') >= 0, shell);
	ok('list-sources: the ucode set has the publisher, the TUN helper and the engine driver',
		index(uc, 'burrow/files/usr/libexec/burrow-publish') >= 0 &&
		index(uc, 'burrow/files/usr/libexec/burrow-tun') >= 0 &&
		index(uc, 'burrow/files/usr/share/ucode/burrow/engine/trusttunnel.uc') >= 0, uc);
	ok('no netifd protocol handler is shipped: netifd loads one only when it starts',
		!length(filter(shell, (f) => index(f, '/lib/netifd/') >= 0)) && index(MK, 'lib/netifd') < 0, shell);
}

// ── a router in a scratch root ────────────────────────────────────────────
//
// R/cfg is /etc (so that a path left unmoved still says /etc/), R/tmp the
// run directory, R/bin what the scripts run, R/calls what they asked, in
// order. The configuration the publisher reads is release 0.2.2's router
// (fixtures/compat-0.2.2): WireGuard instances only.

// `ip` as the kernel would answer: `tuntap add` makes a persistent TUN
// owned by the named user's uid; a query answers with nothing there.
const IP = `#!/bin/sh
echo "ip $*" >> "@R@/calls"
case "$1 $2" in
"tuntap add")
	dev=$4; user=$8
	uid=$(grep "^$user:" "@R@/cfg/passwd" | cut -d: -f3)
	mkdir -p "@R@/sys/class/net/$dev" "@R@/proc/sys/net/ipv6/conf/$dev"
	echo 0x1801 > "@R@/sys/class/net/$dev/tun_flags"
	echo "\${uid:--1}" > "@R@/sys/class/net/$dev/owner"
	echo 0x1090 > "@R@/sys/class/net/$dev/flags"
	echo 1500 > "@R@/sys/class/net/$dev/mtu"
	echo 0 > "@R@/proc/sys/net/ipv6/conf/$dev/disable_ipv6" ;;
"-j -4") echo '[]' ;;
esac
exit 0
`;

const BASE_PASSWD = 'root:x:0:0:root:/root:/bin/ash\nnobody:*:65534:65534:nobody:/var:/bin/false\n' +
	'burrowtun2:x:500:500:burrowtun2:/var/run/burrowtun2:/bin/false\n';
const BASE_GROUP = 'root:x:0:\nnogroup:x:65534:\nburrowtun2:x:500:burrowtun2\n';
const BASE_SHADOW = 'root:::0:99999:7:::\nnobody:*:0:0:99999:7:::\nburrowtun2:x:0:0:99999:7:::\n';

let seq = 0;
function mkroot() {
	let R = sprintf('%s/%d', RUN, ++seq);
	for (let d in [ R, R + '/cfg', R + '/cfg/init.d', R + '/cfg/rc.d', R + '/cfg/burrow', R + '/tmp', R + '/bin',
	                R + '/dev', R + '/dev/net', R + '/opkg', R + '/apk', R + '/pubroot' ])
		mkdir(d, 0o755);
	writefile(R + '/cfg/passwd', BASE_PASSWD);
	writefile(R + '/cfg/group', BASE_GROUP);
	writefile(R + '/cfg/shadow', BASE_SHADOW);
	// The publisher reads <BURROW_TEST_ROOT>/etc/passwd.
	symlink('../cfg', R + '/pubroot/etc');
	symlink('/dev/null', R + '/dev/net/tun');
	writefile(R + '/uci.json', readfile(HERE + '/fixtures/compat-0.2.2/uci-before.json'));
	// Release 0.2.2's state: a provider's store and the registrations.
	writefile(R + '/cfg/burrow/local.json', '{}\n');
	writefile(R + '/cfg/burrow/registrations.json', '{}\n');
	let rec = function(name, rc) {
		writefile(R + '/bin/' + name, '#!/bin/sh\necho "' + name + ' $*" >> "' + R + '/calls"\nexit ' + rc + '\n');
		chmod(R + '/bin/' + name, 0o755);
	};
	for (let c in [ 'logger', 'chgrp', 'chmod', 'lock', 'source' ])
		rec(c, 0);
	for (let c in [ 'nft', 'ubus', 'ifup', 'ifdown' ])
		rec(c, 1);
	writefile(R + '/bin/rpcd-init', '#!/bin/sh\necho "rpcd $*" >> "' + R + '/calls"\n');
	writefile(R + '/bin/uplink', '#!/bin/sh\necho "uplink $*" >> "' + R + '/calls"\n' +
		'[ -e "' + R + '/uplink-fails" ] && { echo "the engines could not be stopped: pv_main (stop)" >&2; exit 1; }\n' +
		'echo \'{"uninstalled":true}\'\n');
	// The real publisher, its paths moved into the root.
	writefile(R + '/bin/publish', '#!/bin/sh\n' +
		'BURROW_TUNNEL_DIR="' + R + '/tmp/burrow-tunnel" BURROW_TEST_ROOT="' + R + '/pubroot" ' +
		'BURROW_PROC_ROOT="' + R + '/proc" BURROW_STATE_DIR="' + R + '/cfg/burrow" BURROW_RUN_DIR="' + R + '/tmp" ' +
		'BURROW_MOCK_UCI="' + R + '/uci.json" ' +
		UCODE + ' ' + getenv('PVT_UCODE_L') + ' -S "' + FILES + '/usr/libexec/burrow-publish" "$@" >> "' + R +
		'/publish.out" 2>&1\nrc=$?\necho "publish $* rc=$rc" >> "' + R + '/calls"\nexit $rc\n');
	// The real TUN helper, its paths moved into the root, and an `ip` as
	// the kernel answers it (IP below).
	writefile(R + '/bin/tun', '#!/bin/sh\n' +
		'BURROW_TEST_ROOT="' + R + '/pubroot" BURROW_SYS_ROOT="' + R + '/sys" BURROW_PROC_ROOT="' + R + '/proc" ' +
		'BURROW_RT_TABLES="' + R + '/rt_tables" BURROW_MOCK_UCI="' + R + '/uci.json" ' +
		UCODE + ' ' + getenv('PVT_UCODE_L') + ' -S "' + FILES + '/usr/libexec/burrow-tun" "$@" >> "' + R +
		'/tun.out" 2>&1\nrc=$?\necho "tun $* rc=$rc" >> "' + R + '/calls"\nexit $rc\n');
	writefile(R + '/bin/ip', replace(IP, '@R@', R));
	for (let c in [ 'rpcd-init', 'uplink', 'publish', 'tun', 'ip' ])
		chmod(R + '/bin/' + c, 0o755);
	// The service: enabled while its rc.d link is there, running while
	// R/burrow-running is.
	writefile(R + '/cfg/init.d/burrow', '#!/bin/sh\necho "burrow $*" >> "' + R + '/calls"\n' +
		'case "$1" in\n' +
		'enable) ln -sf ../init.d/burrow "' + R + '/cfg/rc.d/S99burrow" ;;\n' +
		'disable) rm -f "' + R + '/cfg/rc.d/S99burrow" ;;\n' +
		'enabled) [ -e "' + R + '/cfg/rc.d/S99burrow" ]; exit $? ;;\n' +
		'running) [ -e "' + R + '/burrow-running" ]; exit $? ;;\n' +
		'start) : > "' + R + '/burrow-running" ;;\n' +
		'stop) rm -f "' + R + '/burrow-running" ;;\n' +
		'esac\nexit 0\n');
	chmod(R + '/cfg/init.d/burrow', 0o755);
	// The guards' init script, the real one.
	let init = relocate(readfile(FILES + '/etc/init.d/burrow-tunnel'), [
		[ '#!/bin/sh /etc/rc.common', '#!/bin/sh ' + R + '/rc.common' ],
		[ '/etc/passwd', R + '/cfg/passwd' ], [ '/etc/group', R + '/cfg/group' ],
		[ '/dev/net/tun', R + '/dev/net/tun' ], [ '/usr/libexec/burrow-publish', R + '/bin/publish' ],
		[ '/usr/libexec/burrow-tun', R + '/bin/tun' ], [ '/usr/libexec/burrow-source', R + '/bin/source' ],
		[ '/usr/lib/opkg/info/', R + '/opkg/' ], [ '/lib/apk/packages/', R + '/apk/' ] ]);
	ok('the guards\' init script names no system path the test cannot move', index(init, '/etc/') < 0);
	writefile(R + '/cfg/init.d/burrow-tunnel', init);
	chmod(R + '/cfg/init.d/burrow-tunnel', 0o755);
	// /etc/rc.common, reduced: what an init script is asked, its rc.d link
	// for enable, disable and enabled, start_service for start and boot.
	// /lib/functions.sh (which rc.common sources) is the release's user
	// helpers. A start records whether the engine user is there then.
	writefile(R + '/rc.common', '#!/bin/sh\n' +
		'initscript="$1"; action="$2"; shift 2\n' +
		'name="${initscript##*/}"\n' +
		'. "' + R + '/functions.sh"\n' +
		'boot() { start "$@"; }\n' +
		'start() { start_service "$@"; }\n' +
		'. "$initscript"\n' +
		'case "$action" in\n' +
		'start|boot) u=no; grep -q "^burrowtun:" "' + R + '/cfg/passwd" && u=yes; ' +
		'echo "$name $action user=$u" >> "' + R + '/calls" ;;\n' +
		'*) echo "$name $action" >> "' + R + '/calls" ;;\n' +
		'esac\n' +
		'case "$action" in\n' +
		'enable) ln -sf "../init.d/$name" "' + R + '/cfg/rc.d/S$START$name" ;;\n' +
		'disable) rm -f "' + R + '/cfg/rc.d/S$START$name" ;;\n' +
		'enabled) [ -e "' + R + '/cfg/rc.d/S$START$name" ]; exit $? ;;\n' +
		'start) start ;;\n' +
		'boot) boot ;;\n' +
		'stop) stop_service ;;\n' +
		'esac\n');
	return R;
}

// A fixture's functions with every system path moved into root R; null when
// one is left.
function pm_text(R, file) {
	let f = readfile(FIXTURES + '/' + file);
	if (f == null)
		return null;
	f = relocate(f, [ [ '${IPKG_INSTROOT}/etc/', R + '/cfg/' ], [ '/usr/lib/opkg/info/', R + '/opkg/' ],
	                [ '/lib/apk/packages/', R + '/apk/' ], [ '/etc/rc.common', R + '/rc.common' ],
	                [ '/etc/init.d/', R + '/cfg/init.d/' ], [ '/tmp/luci', R + '/tmp/luci' ],
	                [ '/rootfs-overlay', R + '/overlay' ], [ '/etc/modules.d/', R + '/cfg/modules.d/' ],
	                [ '/etc/sysctl.d/', R + '/cfg/sysctl.d/' ], [ '/etc/uci-defaults/', R + '/cfg/uci-defaults/' ],
	                [ '/etc/group', R + '/cfg/group' ] ]);
	return (index(f, '/etc/') >= 0) ? null : f;
}
// /lib/functions.sh of `release`, as far as these scripts use it.
function pm_functions(R, release) {
	let a = pm_text(R, 'default_postinst-' + release + '.sh');
	let b = pm_text(R, 'lifecycle-' + release + '.sh');
	if (a == null || b == null)
		return null;
	return 'lock() { :; }\nupdate_alternatives() { :; }\n' + a + '\n' + b + '\n';
}

// The package's own script with its paths moved into root R; null when one
// is left. The postinst's drain knows burrow's processes by a tag of this
// run, so it can only ever find its own, and its waits are short.
const TAG = RUN + '/no-such-program/';
function own_script(R, kind) {
	let s = script_of(kind);
	if (s == null)
		return null;
	s = relocate(s, [ [ '/etc/init.d/burrow-tunnel', R + '/cfg/init.d/burrow-tunnel' ],
	                [ '/etc/init.d/burrow', R + '/cfg/init.d/burrow' ], [ '/etc/init.d/rpcd', R + '/bin/rpcd-init' ],
	                [ '/etc/burrow', R + '/cfg/burrow' ], [ '/etc/passwd', R + '/cfg/passwd' ],
	                [ '/etc/shadow', R + '/cfg/shadow' ], [ '/etc/group', R + '/cfg/group' ],
	                [ '/tmp/burrow-tunnel', R + '/tmp/burrow-tunnel' ], [ '/tmp/burrow', R + '/tmp/burrow' ],
	                [ '/usr/bin/burrow-uplink', R + '/bin/uplink' ], [ '/bin/lock', R + '/bin/lock' ],
	                [ '\tbin=/usr/bin/burrow-\n', '\tbin=' + TAG + 'usr/bin/burrow-\n' ],
	                [ '\tmods=/usr/share/ucode/burrow/\n', '\tmods=' + TAG + 'usr/share/ucode/burrow/\n' ],
	                [ '\tmod=burrow.\n', '\tmod=nosuchmodule' + seq + '.\n' ],
	                [ '\twait_s=30\n', '\twait_s=1\n' ], [ '\tgrace_s=5\n', '\tgrace_s=1\n' ] ]);
	// Nothing of the system left: no /etc/, and no /tmp/ outside this root
	// and this run.
	let rest = join('', split(join('', split(s, R + '/')), RUN + '/'));
	return (index(s, '/etc/') >= 0 || index(rest, '/tmp/') >= 0) ? null : s;
}

// The package as a package manager installed it in root R: its file list,
// its USERID where the release keeps it, and the wrappers
// include/package-pack.mk writes around the package's scripts.
const LIST_NOW = [ 'burrow', 'burrow-tunnel' ];
const LIST_022 = [ 'burrow' ];
function package_db(R, release, list) {
	let opkg = (release == '24.10');
	let fl = join('', map(list, (n) => R + '/cfg/init.d/' + n + '\n'));
	let fn = pm_functions(R, release);
	let post = own_script(R, 'postinst'), pre = own_script(R, 'prerm'), rm = own_script(R, 'postrm');
	if (fn == null || post == null || pre == null || rm == null)
		return false;
	// What /etc/rc.common sources: /lib/functions.sh of this release.
	writefile(R + '/functions.sh', fn);
	if (opkg) {
		writefile(R + '/opkg/burrow.list', fl);
		writefile(R + '/opkg/burrow.control', 'Package: burrow\n' + (length(USERID) ? 'Require-User: ' + USERID + '\n' : ''));
		writefile(R + '/opkg/burrow.postinst-pkg', post);
		writefile(R + '/opkg/burrow.prerm-pkg', pre);
		writefile(R + '/opkg/burrow.postrm', rm);
		writefile(R + '/opkg/burrow.postinst', '#!/bin/sh\n[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n' + fn +
			'default_postinst $0 $@\n');
		writefile(R + '/opkg/burrow.prerm', '#!/bin/sh\n' + fn + 'default_prerm $0 $@\n');
	} else {
		writefile(R + '/apk/burrow.list', fl);
		unlink(R + '/apk/burrow.rusers');
		if (length(USERID))
			writefile(R + '/apk/burrow.rusers', USERID + '\n');
		// sed '/^\s*#!/d', as the wrappers are written.
		let body = function(t) { return join('\n', filter(split(t, '\n'), (l) => !match(l, /^[ \t]*#!/))); };
		let install = '#!/bin/sh\n[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n' + fn +
			'export root="${IPKG_INSTROOT}"\nexport pkgname="burrow"\nadd_group_and_user\ndefault_postinst\n' + body(post);
		writefile(R + '/apk/burrow.post-install', install);
		writefile(R + '/apk/burrow.post-upgrade', '#!/bin/sh\nexport PKG_UPGRADE=1\n' + body(install));
		writefile(R + '/apk/burrow.pre-deinstall', '#!/bin/sh\n' + fn +
			'export root="${IPKG_INSTROOT}"\nexport pkgname="burrow"\ndefault_prerm\n' + body(pre));
		writefile(R + '/apk/burrow.post-deinstall', rm);
	}
	return true;
}

// Run one of the package manager's steps in root R; its output and status.
function pm_step(R, env, script, args) {
	let p = popen(sprintf('cd %s && env PATH=%s:"$PATH" BURROW_RUN_DIR=%s IPKG_INSTROOT= %s sh %s %s 2>&1; echo "rc=$?"',
		q(R), q(R + '/bin'), q(R + '/tmp'), env, q(script), args), 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	let m = match(out, /rc=([0-9]+)$/);
	return { rc: m ? int(m[1]) : -1, out: trim(replace(out, /rc=[0-9]+$/, '')) };
}

// An install, an upgrade (from the package's file list `from`) or a
// removal, as `release`'s package manager runs it.
function install(R, release) {
	if (!package_db(R, release, LIST_NOW))
		return null;
	return (release == '24.10') ? pm_step(R, 'PKG_UPGRADE=0', R + '/opkg/burrow.postinst', 'configure')
		: pm_step(R, '', R + '/apk/burrow.post-install', '');
}
function upgrade(R, release, from) {
	if (release == '24.10') {
		// opkg runs the old package's prerm first, with its file list.
		if (!package_db(R, release, from))
			return null;
		let r = pm_step(R, 'PKG_UPGRADE=1', R + '/opkg/burrow.prerm', 'upgrade 0.0.0-r1');
		if (r.rc != 0)
			return r;
		if (!package_db(R, release, LIST_NOW))
			return null;
		return pm_step(R, 'PKG_UPGRADE=1', R + '/opkg/burrow.postinst', 'configure');
	}
	if (!package_db(R, release, LIST_NOW))
		return null;
	return pm_step(R, '', R + '/apk/burrow.post-upgrade', '');
}
// The removal: the prerm, and the postrm only once the prerm went through.
function remove(R, release) {
	if (!package_db(R, release, LIST_NOW))
		return null;
	let opkg = (release == '24.10');
	let pre = opkg ? pm_step(R, '', R + '/opkg/burrow.prerm', 'remove') : pm_step(R, '', R + '/apk/burrow.pre-deinstall', '');
	if (pre.rc != 0)
		return { pre: pre, post: null };
	let post = opkg ? pm_step(R, '', R + '/opkg/burrow.postrm', 'remove') : pm_step(R, '', R + '/apk/burrow.post-deinstall', '');
	return { pre: pre, post: post };
}

function calls(R) { return lines(readfile(R + '/calls')); }
function reset_calls(R) { unlink(R + '/calls'); unlink(R + '/publish.out'); }
function enabled(R, name) { return lstat(R + '/cfg/rc.d/' + ((name == 'burrow') ? 'S99burrow' : 'S19burrow-tunnel')) != null; }
function entry(R, file, name) {
	for (let l in lines(readfile(R + '/cfg/' + file)))
		if (index(l, name + ':') == 0)
			return split(l, ':');
	return null;
}
function count(list, line) { return length(filter(list, (l) => l == line)); }
function first(list, prefix) {
	for (let i = 0; i < length(list); i++)
		if (index(list[i], prefix) == 0)
			return i;
	return -1;
}
// Nothing was asked of nft, procd or netifd, nothing logged, and no guard
// state written: the guards' publication of a WireGuard-only router.
function quiet(R) {
	let c = calls(R);
	return length(filter(c, (l) => match(l, /^(nft|ubus|ifup|ifdown|logger|ip) /))) == 0 &&
		stat(R + '/tmp/burrow-tunnel') == null && trim(readfile(R + '/publish.out') || '') == '' &&
		trim(readfile(R + '/tun.out') || '') == '';
}
// The engine user as the package manager adds it for burrowtun:burrowtun:
// a dynamic uid, its own group (dynamic gid) as its primary group and as a
// member, a shadow entry; the look-alike user beside it untouched.
function engine_user(R) {
	let u = entry(R, 'passwd', 'burrowtun'), g = entry(R, 'group', 'burrowtun'), s = entry(R, 'shadow', 'burrowtun');
	return u != null && g != null && s != null && int(u[2]) >= 32768 && u[3] == g[2] && int(g[2]) >= 32768 &&
		index(split(g[3] || '', ','), 'burrowtun') >= 0 && u[6] == '/bin/false' &&
		entry(R, 'passwd', 'burrowtun2') != null && entry(R, 'group', 'burrowtun2') != null &&
		count(lines(readfile(R + '/cfg/passwd')), join(':', u)) == 1;
}

const RELEASES = [ '24.10', '25.12', 'snapshot' ];

// ── install ───────────────────────────────────────────────────────────────
for (let rel in RELEASES) {
	let R = mkroot();
	let r = install(R, rel);
	ok(rel + ': the package manager runs the install', r != null && r.rc == 0, r);
	if (r == null)
		continue;
	let c = calls(R);
	ok(rel + ': install: the engine user and its group are added, dynamic ids', engine_user(R),
		[ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group') ]);
	ok(rel + ': install: the guards\' init script is enabled and started, the user already there',
		enabled(R, 'burrow-tunnel') && first(c, 'burrow-tunnel start') >= 0 &&
		first(c, 'burrow-tunnel start user=no') < 0, c);
	ok(rel + ': install: its publication succeeds', index(c, 'publish boot rc=0') >= 0, c);
	ok(rel + ': install: then the core\'s TUNs are made, after the guards', index(c, 'tun boot rc=0') >
		index(c, 'publish boot rc=0'), c);
	ok(rel + ': install: on a WireGuard-only router it asks nothing of nft, procd or netifd, logs nothing, ' +
		'writes no guard state', quiet(R), [ c, readfile(R + '/publish.out') ]);
	ok(rel + ': install: the service is enabled and running', enabled(R, 'burrow') && stat(R + '/burrow-running') != null, c);
	ok(rel + ': install: the TUN device is granted to the engine user\'s group',
		index(c, 'chgrp burrowtun ' + R + '/dev/net/tun') >= 0, c);
}

// ── an upgrade from release 0.2.2 ─────────────────────────────────────────
// 0.2.2 had no guards' init script and no engine user; its service is
// enabled and running, with its state in /etc/burrow.
for (let rel in RELEASES) {
	let R = mkroot();
	symlink('../init.d/burrow', R + '/cfg/rc.d/S99burrow');
	writefile(R + '/burrow-running', '');
	let r = upgrade(R, rel, LIST_022);
	ok(rel + ': the package manager runs the upgrade from 0.2.2', r != null && r.rc == 0, r);
	if (r == null)
		continue;
	let c = calls(R);
	ok(rel + ': from 0.2.2: the engine user and its group are added', engine_user(R), readfile(R + '/cfg/passwd'));
	ok(rel + ': from 0.2.2: the guards\' init script is enabled from now on', enabled(R, 'burrow-tunnel'), c);
	ok(rel + ': from 0.2.2: and it has run, with the user there', first(c, 'burrow-tunnel start user=yes') >= 0 &&
		first(c, 'burrow-tunnel start user=no') < 0 && index(c, 'publish boot rc=0') >= 0, c);
	ok(rel + ': from 0.2.2: nothing asked of nft, procd or netifd, nothing logged, no guard state: the tunnels stay up',
		quiet(R), [ c, readfile(R + '/publish.out') ]);
	ok(rel + ': from 0.2.2: the service is running at the end, as after any upgrade', enabled(R, 'burrow') &&
		stat(R + '/burrow-running') != null, c);
	ok(rel + ': from 0.2.2: the state is kept', readfile(R + '/cfg/burrow/local.json') == '{}\n' &&
		readfile(R + '/cfg/burrow/registrations.json') == '{}\n');
}

// ── an upgrade of this version, and a reinstall over a user already there ─
for (let rel in RELEASES) {
	let R = mkroot();
	install(R, rel);
	let pw = readfile(R + '/cfg/passwd'), gr = readfile(R + '/cfg/group'), sw = readfile(R + '/cfg/shadow');
	reset_calls(R);
	let r = upgrade(R, rel, LIST_NOW);
	let c = calls(R);
	ok(rel + ': an upgrade succeeds', r != null && r.rc == 0, r);
	ok(rel + ': an upgrade keeps the engine user, its group and its ids as they are',
		readfile(R + '/cfg/passwd') == pw && readfile(R + '/cfg/group') == gr && readfile(R + '/cfg/shadow') == sw);
	ok(rel + ': an upgrade starts the guards\' init script once, as the package manager does, and leaves it enabled',
		count(c, 'burrow-tunnel start user=yes') == 1 && enabled(R, 'burrow-tunnel') &&
		count(c, 'burrow-tunnel enable') == 0, c);
	ok(rel + ': an upgrade asks nothing of nft, procd or netifd on a WireGuard-only router', quiet(R), c);

	R = mkroot();
	writefile(R + '/cfg/passwd', BASE_PASSWD + 'burrowtun:x:40000:40001:burrowtun:/var/run/burrowtun:/bin/false\n');
	writefile(R + '/cfg/group', BASE_GROUP + 'burrowtun:x:40001:burrowtun\n');
	writefile(R + '/cfg/shadow', BASE_SHADOW + 'burrowtun:x:0:0:99999:7:::\n');
	pw = readfile(R + '/cfg/passwd');
	gr = readfile(R + '/cfg/group');
	r = install(R, rel);
	ok(rel + ': an install over an engine user already there keeps it, its uid and its group',
		r != null && r.rc == 0 && readfile(R + '/cfg/passwd') == pw && readfile(R + '/cfg/group') == gr,
		[ r, readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group') ]);
}

// ── the postinst alone: the guards before the service ─────────────────────
{
	let R = mkroot();
	symlink('../init.d/burrow', R + '/cfg/rc.d/S99burrow');
	// What rc.common sources.
	writefile(R + '/functions.sh', pm_functions(R, '24.10') || '');
	let s = own_script(R, 'postinst');
	ok('the postinst names no path the test cannot move', s != null);
	if (s != null) {
		writefile(R + '/postinst.sh', s);
		let r = pm_step(R, 'PKG_UPGRADE=1', R + '/postinst.sh', 'configure');
		let c = calls(R);
		ok('an upgrade from 0.2.2: the postinst enables the guards\' init script and starts it before the service',
			r.rc == 0 && enabled(R, 'burrow-tunnel') && first(c, 'burrow-tunnel start') >= 0 &&
			first(c, 'burrow-tunnel start') < first(c, 'burrow start'), c);
		ok('and only after the old version\'s processes are gone and rpcd is reloaded',
			first(c, 'burrow stop') >= 0 && first(c, 'burrow stop') < first(c, 'rpcd reload') &&
			first(c, 'rpcd reload') < first(c, 'burrow-tunnel '), c);
		reset_calls(R);
		r = pm_step(R, 'PKG_UPGRADE=1', R + '/postinst.sh', 'configure');
		c = calls(R);
		ok('once enabled, the postinst leaves the guards\' init script to the package manager',
			r.rc == 0 && first(c, 'burrow-tunnel start') < 0 && count(c, 'burrow-tunnel enable') == 0, c);
		reset_calls(R);
		unlink(R + '/cfg/rc.d/S19burrow-tunnel');
		r = pm_step(R, 'PKG_UPGRADE=0', R + '/postinst.sh', 'configure');
		ok('an install leaves it to the package manager too', r.rc == 0 && !enabled(R, 'burrow-tunnel') &&
			first(calls(R), 'burrow-tunnel') < 0, calls(R));
	}
}

// ── boot ──────────────────────────────────────────────────────────────────
function boot(R) {
	reset_calls(R);
	// As /etc/rc.d/S19burrow-tunnel is run: through rc.common.
	return pm_step(R, '', R + '/rc.common', q(R + '/cfg/init.d/burrow-tunnel') + ' boot');
}
for (let rel in RELEASES) {
	let R = mkroot();
	install(R, rel);
	let pw = readfile(R + '/cfg/passwd'), gr = readfile(R + '/cfg/group'), sw = readfile(R + '/cfg/shadow');
	let r = boot(R);
	let c = calls(R);
	ok(rel + ': boot with the engine user there: nothing is written to the user database, nothing logged',
		r.rc == 0 && readfile(R + '/cfg/passwd') == pw && readfile(R + '/cfg/group') == gr &&
		readfile(R + '/cfg/shadow') == sw && first(c, 'logger') < 0, [ r, c ]);
	ok(rel + ': boot: the device is granted, then the guards are published',
		first(c, 'chgrp burrowtun') >= 0 && first(c, 'chgrp burrowtun') < first(c, 'publish boot') &&
		index(c, 'publish boot rc=0') >= 0, c);
	ok(rel + ': boot of a WireGuard-only router: nothing asked of nft, procd or netifd, no guard state', quiet(R), c);

	// A backup from before the install restored over the user database.
	writefile(R + '/cfg/passwd', BASE_PASSWD);
	writefile(R + '/cfg/group', BASE_GROUP);
	writefile(R + '/cfg/shadow', BASE_SHADOW);
	r = boot(R);
	c = calls(R);
	ok(rel + ': boot with the engine user missing: it is added again, as the package manager adds it',
		r.rc == 0 && engine_user(R), [ r, readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group') ]);
	ok(rel + ': and that is logged once', length(filter(c, (l) => index(l, 'logger ') == 0)) == 1 &&
		index(c[first(c, 'logger')], 'burrowtun') >= 0, c);
	ok(rel + ': the device is granted to its group after it is back, and the publication follows',
		first(c, 'chgrp burrowtun') > first(c, 'logger') && first(c, 'publish boot') > first(c, 'chgrp burrowtun'), c);

	// The group survived, the user did not: the user gets the group's gid.
	writefile(R + '/cfg/passwd', BASE_PASSWD);
	writefile(R + '/cfg/group', BASE_GROUP + 'burrowtun:x:33000:\n');
	writefile(R + '/cfg/shadow', BASE_SHADOW);
	r = boot(R);
	let u = entry(R, 'passwd', 'burrowtun'), g = entry(R, 'group', 'burrowtun');
	ok(rel + ': a group left without its user: the user is added with the group\'s gid as its primary group',
		r.rc == 0 && u != null && g != null && u[3] == '33000' && g[2] == '33000' && g[3] == 'burrowtun',
		[ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group') ]);

	// The user survived, its group did not: the group is added again, and
	// the device granted to it; the user is left as it is.
	writefile(R + '/cfg/passwd', BASE_PASSWD + 'burrowtun:x:33001:33002:burrowtun:/var/run/burrowtun:/bin/false\n');
	writefile(R + '/cfg/group', BASE_GROUP);
	writefile(R + '/cfg/shadow', BASE_SHADOW + 'burrowtun:x:0:0:99999:7:::\n');
	pw = readfile(R + '/cfg/passwd');
	r = boot(R);
	c = calls(R);
	g = entry(R, 'group', 'burrowtun');
	ok(rel + ': a user left without its group: the group is added again, the user untouched, and that is logged',
		r.rc == 0 && g != null && int(g[2]) >= 32768 && g[3] == 'burrowtun' && readfile(R + '/cfg/passwd') == pw &&
		first(c, 'logger') >= 0 && first(c, 'chgrp burrowtun') > first(c, 'logger'),
		[ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group'), c ]);
}
{
	// The package's metadata gone as well: nothing to add the user from.
	let R = mkroot();
	install(R, '24.10');
	unlink(R + '/opkg/burrow.control');
	writefile(R + '/cfg/passwd', BASE_PASSWD);
	writefile(R + '/cfg/group', BASE_GROUP);
	let r = boot(R);
	let c = calls(R);
	ok('boot without the package\'s metadata: no user is made up, the failure is logged, the publication still runs',
		r.rc == 0 && entry(R, 'passwd', 'burrowtun') == null && first(c, 'logger') >= 0 &&
		index(c, 'publish boot rc=0') >= 0 && first(c, 'chgrp') < 0, c);
}

// A package declaration that names another user, or more than the engine
// user: boot makes nothing up from it, says the engine user could not be
// added, and publishes.
for (let rel in RELEASES) {
	for (let decl in [ 'unintended:unintended', 'burrowtun:burrowtun extra:extra', 'burrowtun=0:burrowtun=0',
	                   '-n burrowtun:burrowtun', '-e burrowtun:burrowtun', '-e burrowtun:burrowtun\\c other=0:root=0',
	                   '-e burrowtun\\x3aburrowtun', '*', 'burrowtun:burrowtu[n]' ]) {
		let R = mkroot();
		install(R, rel);
		let pw = BASE_PASSWD, gr = BASE_GROUP;
		writefile(R + '/cfg/passwd', pw);
		writefile(R + '/cfg/group', gr);
		if (rel == '24.10')
			writefile(R + '/opkg/burrow.control', 'Package: burrow\nRequire-User: ' + decl + '\n');
		else
			writefile(R + '/apk/burrow.rusers', decl + '\n');
		// A file the boot's working directory holds, named as the one word
		// a pattern there would become.
		writefile(R + '/burrowtun:burrowtun', '');
		let r = boot(R);
		let c = calls(R);
		ok(sprintf('%s: boot with a declaration of %s: no user or group is made, the failure is logged, the ' +
			'publication runs', rel, decl), r.rc == 0 && readfile(R + '/cfg/passwd') == pw &&
			readfile(R + '/cfg/group') == gr && length(filter(c, (l) => index(l, 'logger ') == 0 &&
			index(l, 'could not be added') >= 0)) == 1 && index(c, 'publish boot rc=0') >= 0,
			[ c, readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group') ]);
	}
}

// ── removal ───────────────────────────────────────────────────────────────
// The router as the package leaves it running: the user, the guards' run
// directory and the private directory with what is in them, the state.
function running_router(rel) {
	let R = mkroot();
	install(R, rel);
	for (let d in [ R + '/tmp/burrow', R + '/tmp/burrow-tunnel', R + '/tmp/burrow-tunnel/pv_main' ])
		mkdir(d, 0o700);
	writefile(R + '/tmp/burrow/burrow_tunnel_publish.lock', '');
	writefile(R + '/tmp/burrow-tunnel/pubstate.json', '{"instances":{},"epoch":3,"published":false}\n');
	writefile(R + '/tmp/burrow-tunnel/pv_main/intent.json', '{}\n');
	mkdir(R + '/cfg/burrow/nft', 0o700);
	writefile(R + '/cfg/burrow/nft/burrow.nft', '# copy\n');
	writefile(R + '/cfg/burrow/tunnels.json', '{}\n');
	// Somebody else's in the run directory.
	mkdir(R + '/tmp/burrowed', 0o700);
	reset_calls(R);
	return R;
}
for (let rel in RELEASES) {
	let R = running_router(rel);
	let r = remove(R, rel);
	let c = calls(R);
	ok(rel + ': the removal goes through', r != null && r.pre.rc == 0 && r.post != null && r.post.rc == 0, r);
	if (r == null)
		continue;
	ok(rel + ': removal: the prerm takes everything back first, with the service stopped',
		first(c, 'burrow stop') >= 0 && first(c, 'burrow stop') < first(c, 'uplink --uninstall'), c);
	ok(rel + ': removal: the engine user and its group are gone, from passwd, shadow and group',
		entry(R, 'passwd', 'burrowtun') == null && entry(R, 'group', 'burrowtun') == null &&
		entry(R, 'shadow', 'burrowtun') == null,
		[ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group'), readfile(R + '/cfg/shadow') ]);
	ok(rel + ': removal: everything else in them stays as it was', readfile(R + '/cfg/passwd') == BASE_PASSWD &&
		readfile(R + '/cfg/group') == BASE_GROUP && readfile(R + '/cfg/shadow') == BASE_SHADOW,
		[ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/group'), readfile(R + '/cfg/shadow') ]);
	ok(rel + ': removal: the guards\' run directory and the private directory are gone, and /etc/burrow',
		lstat(R + '/tmp/burrow-tunnel') == null && lstat(R + '/tmp/burrow') == null &&
		lstat(R + '/cfg/burrow') == null, lsdir(R + '/tmp'));
	ok(rel + ': removal: nothing else of the run directory', stat(R + '/tmp/burrowed') != null);
	ok(rel + ': removal: the user database is edited under its lock',
		first(c, 'lock ') >= 0 && first(c, 'lock -u ') > first(c, 'lock '), c);
	ok(rel + ': removal: both init scripts are disabled and rpcd reloaded', !enabled(R, 'burrow') &&
		!enabled(R, 'burrow-tunnel') && first(c, 'rpcd reload') >= 0, c);
	ok(rel + ': removal: nothing asked of nft, procd or netifd by the scripts themselves, nothing logged',
		length(filter(c, (l) => match(l, /^(nft|ubus|ifup|ifdown|logger) /))) == 0, c);
	ok(rel + ': removal: the scripts say nothing', r.pre.out == '' && r.post.out == '', r);

	// A removal the prerm cannot finish: it fails, saying why, and the
	// package manager stops there; everything stays for the retry.
	R = running_router(rel);
	writefile(R + '/uplink-fails', '');
	let pw = readfile(R + '/cfg/passwd');
	r = remove(R, rel);
	ok(rel + ': a removal that cannot finish fails, and says why', r != null && r.pre.rc != 0 && r.post == null &&
		index(r.pre.out, 'the engines could not be stopped') >= 0, r);
	ok(rel + ': and leaves the user, the run directories and the state for the retry',
		readfile(R + '/cfg/passwd') == pw && stat(R + '/tmp/burrow-tunnel/pubstate.json') != null &&
		stat(R + '/tmp/burrow') != null && stat(R + '/cfg/burrow/tunnels.json') != null);
	unlink(R + '/uplink-fails');
	r = remove(R, rel);
	ok(rel + ': the retry goes through and takes it all', r != null && r.pre.rc == 0 && r.post != null &&
		r.post.rc == 0 && entry(R, 'passwd', 'burrowtun') == null && lstat(R + '/tmp/burrow-tunnel') == null, r);

	// A user database that cannot be edited: the postrm says which file,
	// fails, so that the package manager reports it, and still does the rest.
	R = running_router(rel);
	writefile(R + '/bin/sed', '#!/bin/sh\necho "sed $*" >> "' + R + '/calls"\nexit 1\n');
	chmod(R + '/bin/sed', 0o755);
	r = remove(R, rel);
	ok(rel + ': a user database that cannot be edited fails the postrm, naming the file, and the rest is done',
		r != null && r.pre.rc == 0 && r.post != null && r.post.rc != 0 &&
		index(r.post.out, 'could not be taken out of ' + R + '/cfg/passwd') >= 0 &&
		lstat(R + '/tmp/burrow-tunnel') == null && stat(R + '/cfg/burrow') == null &&
		index(calls(R), 'lock -u /var/lock/passwd') >= 0 && first(calls(R), 'rpcd reload') >= 0, [ r, calls(R) ]);
}

// ── a forced reinstall ───────────────────────────────────────────────────
// opkg's `install --force-reinstall burrow` removes the package as `opkg
// remove` does (prerm and postrm "remove", PKG_UPGRADE=0) and installs it
// again. Told by the action of the opkg above the scripts, which installs, it
// is kept as an upgrade: nothing taken back, no key, state or user lost, and
// said. What the package file is called tells nothing. Anything else that
// runs the removal is the removal. Here a stand-in named opkg runs the three
// scripts with the words it was given, as opkg does.
{
	let pm = function(R, words) {
		mkdir(R + '/pm', 0o755);
		writefile(R + '/pm/opkg', sprintf('#!/bin/sh
sh %s remove || exit 1
sh %s remove || exit 2
' +
			'PKG_UPGRADE=0 sh %s configure
', q(R + '/opkg/burrow.prerm'), q(R + '/opkg/burrow.postrm'),
			q(R + '/opkg/burrow.postinst')));
		if (!package_db(R, '24.10', LIST_NOW))
			return null;
		return pm_step(R, '', R + '/pm/opkg', words);
	};
	let kept = function(R) {
		return entry(R, 'passwd', 'burrowtun') != null && stat(R + '/cfg/burrow/tunnels.json') != null &&
			stat(R + '/tmp/burrow-tunnel/pubstate.json') != null && index(calls(R), 'uplink --uninstall') < 0;
	};
	for (let c in [
		[ 'install --force-reinstall burrow', true ],
		[ '--force-reinstall install burrow', true ],
		[ 'install --force-rei burrow', true ],
		[ 'install --force_reinstall burrow', true ],
		[ 'install -force-reinstall burrow', true ],
		[ 'install --force-reinstall /tmp/pkgs/burrow_0.3.0-r1_all.ipk', true ],
		[ 'install --force-reinstall /tmp/mt/burrow.ipk', true ],
		[ 'install --force-reinstall ./core.ipk', true ],
		[ 'install --force-reinstall https://example.org/dl/core.ipk', true ],
		[ 'install --force-reinstall "/tmp/my files/the core.ipk"', true ],
		[ 'install --force-reinstall /tmp/a.ipk /tmp/b.ipk', true ],
		[ 'install --force-reinstall "burrow*"', true ],
		// Orphaned by the removal of the package named, and a dependency
		// of it again a moment later.
		[ 'install --autoremove --force-reinstall burrow-adguard', true ],
		// `option force_reinstall` in opkg.conf.
		[ 'install burrow', true ],
		// The action is the first word that is no option and no value of one.
		[ '--dest root --cache /tmp/c install --force-reinstall burrow', true ],
		[ '--tmp-dir remove install --force-reinstall burrow', true ],
		[ '--cache=remove install --force-reinstall burrow', true ],
		[ '-V2 -A -o/ install --force-reinstall burrow', true ],
		[ '--force-reinstall -- install burrow remove', true ],
		[ 'install --force-reinstall burrow remove', true ],
		[ '--cache install remove burrow', false ],
		[ '--tmp-dir install remove --force-depends burrow', false ],
		[ 'remove burrow install', false ],
		[ '-t install remove burrow', false ],
		[ '-d install remove burrow', false ],
		[ '-f install remove burrow', false ],
		[ '-Al install remove burrow', false ],
		[ '-dest install remove burrow', false ],
		[ '--conf install remove burrow', false ],
		[ '--offline install remove burrow', false ],
		[ '--lists_d install remove burrow', false ],
		[ '--add-arch install --add-d install --verify-prog install remove burrow', false ],
		[ '--cache=install remove burrow', false ],
		// Short options run together, the last one with a value; one that
		// only looks like it.
		[ '-Aid remove install --force-reinstall burrow', true ],
		[ '-Aid install remove burrow', false ],
		[ '-nodeps install --force-reinstall remove', true ],
		// An empty value is not seen, and the action taken for it: kept
		// only without a word that says remove.
		[ '--cache "" install --force-reinstall burrow', true ],
		[ '--cache "" remove burrow', false ],
		// Words are taken as they are: the working directory has a file
		// called install and one called remove (below).
		[ 'remove "*"', false ],
		[ '--cache "*" install --force-reinstall burrow', true ],
		[ 'remove burrow', false ],
		[ 'remove --force-reinstall burrow', false ],
		[ 'remove --force-depends burrow', false ],
		[ 'remove --force-removal-of-dependent-packages burrow', false ],
		[ 'remove --autoremove burrow-adguard luci-app-burrow', false ],
		[ 'upgrade burrow-adguard', false ]
	]) {
		let R = running_router('24.10');
		writefile(R + '/install', '');
		writefile(R + '/remove', '');
		let r = pm(R, c[0]);
		if (c[1])
			ok('opkg ' + c[0] + ': kept as an upgrade, nothing taken back, the engine user and the state stay, said',
				r != null && r.rc == 0 && kept(R) && index(r.out, 'are kept, as on an upgrade') >= 0,
				[ r, calls(R) ]);
		else
			ok('opkg ' + c[0] + ': the removal it is, everything taken back', r != null && r.rc == 0 &&
				index(calls(R), 'uplink --uninstall') >= 0 && entry(R, 'passwd', 'burrowtun') != null &&
				lstat(R + '/cfg/burrow/tunnels.json') == null &&
				index(r.out, 'are kept') < 0, [ r, calls(R) ]);
	}
	// The same scripts, run by something that is not opkg, are a removal.
	{
		let R = running_router('24.10');
		package_db(R, '24.10', LIST_NOW);
		mkdir(R + '/pm', 0o755);
		writefile(R + '/pm/notopkg', sprintf('#!/bin/sh
sh %s remove
', q(R + '/opkg/burrow.prerm')));
		let r = pm_step(R, '', R + '/pm/notopkg', 'install --force-reinstall burrow');
		ok('the same words given to something that is not opkg: the removal it is', r.rc == 0 &&
			index(calls(R), 'uplink --uninstall') >= 0, [ r, calls(R) ]);
	}
	// The stand-in above is a script, an argument of its shell. As on a
	// router, a program that is opkg itself: the interpreter under that
	// name, which takes the action for the name of its script.
	for (let action in [ 'install', 'remove' ]) {
		let R = running_router('24.10');
		mkdir(R + '/pm', 0o755);
		system('ln -s "$(command -v ' + q(getenv('UCODE') || 'ucode') + ')" ' + q(R + '/pm/opkg'));
		writefile(R + '/' + action, sprintf('system(%J);\nsystem(%J);\n', 'sh ' + q(R + '/opkg/burrow.prerm') + ' remove',
			'sh ' + q(R + '/opkg/burrow.postrm') + ' remove'));
		writefile(R + '/pm/run', '#!/bin/sh\n' + q(R + '/pm/opkg') + ' ' + action + ' burrow\n');
		package_db(R, '24.10', LIST_NOW);
		let r = pm_step(R, '', R + '/pm/run', '');
		let gone = index(calls(R), 'uplink --uninstall') >= 0 && lstat(R + '/cfg/burrow/tunnels.json') == null;
		ok('a program that is opkg, ' + action + ': ' + ((action == 'install') ? 'kept' : 'the removal it is'),
			r.rc == 0 && ((action == 'install') ? kept(R) && index(r.out, 'are kept') >= 0 : gone), [ r, calls(R) ]);
	}
	// Nor does a program further up count that was only given such words, or
	// another opkg above the one that removes.
	for (let above in [ 'maintenance', 'other/opkg' ]) {
		let R = running_router('24.10');
		for (let d in [ '/pm', '/pm/other' ])
			mkdir(R + d, 0o755);
		writefile(R + '/pm/' + above, sprintf('#!/bin/sh\nsh %s remove burrow\n', q(R + '/pm/opkg')));
		writefile(R + '/pm/opkg', sprintf('#!/bin/sh\nsh %s remove || exit 1\nsh %s remove\n', q(R + '/opkg/burrow.prerm'),
			q(R + '/opkg/burrow.postrm')));
		package_db(R, '24.10', LIST_NOW);
		let r = pm_step(R, '', R + '/pm/' + above, (above == 'maintenance') ? q(R + '/pm/opkg') + ' install' : 'install burrow');
		ok('opkg remove, run by ' + above + ' with an install in its words: the removal it is', r.rc == 0 &&
			index(calls(R), 'uplink --uninstall') >= 0 && lstat(R + '/cfg/burrow/tunnels.json') == null, [ r, calls(R) ]);
	}
	// And a program between opkg and the scripts that has them does not hide it.
	{
		let R = running_router('24.10');
		mkdir(R + '/pm', 0o755);
		writefile(R + '/pm/between', sprintf('#!/bin/sh\nsh %s remove\n', q(R + '/opkg/burrow.prerm')));
		writefile(R + '/pm/opkg', sprintf('#!/bin/sh\nsh %s %s remove\n', q(R + '/pm/between'), q(R + '/pm/opkg')));
		package_db(R, '24.10', LIST_NOW);
		let r = pm_step(R, '', R + '/pm/opkg', 'install --force-reinstall burrow');
		ok('opkg install, with a program below it that has the words of a removal: kept', r.rc == 0 && kept(R), [ r, calls(R) ]);
	}
	// apk's reinstall (apk fix --reinstall) runs the upgrade scripts: only
	// post-upgrade of the ones OpenWrt writes, which takes nothing back.
	{
		let R = running_router('25.12');
		package_db(R, '25.12', LIST_NOW);
		let r = pm_step(R, '', R + '/apk/burrow.post-upgrade', '');
		ok('apk fix --reinstall (post-upgrade only): nothing taken back, the engine user and the state stay',
			r.rc == 0 && kept(R), [ r, calls(R) ]);
	}
}

// ── the user database: its locks, what else uses the group, read errors ──
//
// OpenWrt's user helpers add a user (and a group's member) under
// /var/lock/passwd and a group under /var/lock/group, each on its own. The
// postrm holds both, in that order, for the whole edit; it edits only once
// both are taken, releases only what it took, and releases them when it is
// ended by a signal too. A group another account still uses (as its
// primary group, or as a member) stays. A file that cannot be read is not
// a file without the user.
{
	// A program in R/bin that records its call and its file argument, then
	// runs the host's own.
	let wrap = function(R, name, host, extra) {
		writefile(R + '/bin/' + name, '#!/bin/sh\n' + (extra || '') + 'for a; do f="$a"; done\n' +
			'echo "' + name + ' $f" >> "' + R + '/calls"\nexec ' + host + ' "$@"\n');
		chmod(R + '/bin/' + name, 0o755);
	};
	for (let rel in RELEASES) {
		// The order of the locks and the edits.
		let R = running_router(rel);
		wrap(R, 'sed', '/usr/bin/sed');
		let r = remove(R, rel);
		let c = calls(R);
		let lp = first(c, 'lock /var/lock/passwd'), lg = first(c, 'lock /var/lock/group');
		let up = first(c, 'lock -u /var/lock/passwd'), ug = first(c, 'lock -u /var/lock/group');
		let edits = filter(c, (l) => index(l, 'sed ' + R + '/cfg/') == 0);
		let at = (f) => index(c, 'sed ' + R + '/cfg/' + f);
		ok(rel + ': removal: passwd, shadow and group are edited holding the passwd lock and then the group lock, ' +
			'released in turn', r.post != null && r.post.rc == 0 && length(edits) == 3 && lp >= 0 && lp < lg &&
			lg < at('passwd') && lg < at('shadow') && lg < at('group') && at('passwd') < ug && at('shadow') < ug &&
			at('group') < ug && ug < up, c);

		// The passwd lock refused: nothing is edited, nothing released
		// that this run did not take, and the removal fails, naming it.
		R = running_router(rel);
		let db = [ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/shadow'), readfile(R + '/cfg/group') ];
		writefile(R + '/bin/lock', '#!/bin/sh\necho "lock $*" >> "' + R + '/calls"\n[ "$1" = -u ] && exit 0\nexit 1\n');
		r = remove(R, rel);
		c = calls(R);
		let same_db = (R) => readfile(R + '/cfg/passwd') == db[0] && readfile(R + '/cfg/shadow') == db[1] &&
			readfile(R + '/cfg/group') == db[2];
		ok(rel + ': the passwd lock refused: the user database is left as it was, no lock released, the postrm ' +
			'fails naming the lock, and the rest is done', r.post != null && r.post.rc != 0 && same_db(R) &&
			first(c, 'lock -u') < 0 && index(r.post.out, '/var/lock/passwd') >= 0 &&
			lstat(R + '/tmp/burrow-tunnel') == null && first(c, 'rpcd reload') >= 0, [ r, c ]);

		// The group lock refused once the passwd lock is held: nothing is
		// edited, and only the passwd lock is released.
		R = running_router(rel);
		db = [ readfile(R + '/cfg/passwd'), readfile(R + '/cfg/shadow'), readfile(R + '/cfg/group') ];
		writefile(R + '/bin/lock', '#!/bin/sh\necho "lock $*" >> "' + R + '/calls"\n' +
			'[ "$1" = /var/lock/group ] && exit 1\nexit 0\n');
		r = remove(R, rel);
		c = calls(R);
		ok(rel + ': the group lock refused: nothing edited, the passwd lock released and not the group\'s, the ' +
			'postrm fails naming it', r.post != null && r.post.rc != 0 && same_db(R) &&
			first(c, 'lock -u /var/lock/passwd') > first(c, 'lock /var/lock/group') &&
			first(c, 'lock -u /var/lock/group') < 0 && index(r.post.out, '/var/lock/group') >= 0, [ r, c ]);

		// Ended by a signal in the middle of the edit: both locks are
		// released, and the postrm fails.
		R = running_router(rel);
		wrap(R, 'sed', '/usr/bin/sed', 'kill -TERM $PPID\n');
		r = remove(R, rel);
		c = calls(R);
		ok(rel + ': a postrm ended by a signal while it edits releases both locks and fails',
			r.post != null && r.post.rc != 0 && first(c, 'lock -u /var/lock/group') > first(c, 'sed ') &&
			first(c, 'lock -u /var/lock/passwd') > first(c, 'lock -u /var/lock/group'), [ r, c ]);
		for (let sig in [ 'HUP', 'INT' ]) {
			R = running_router(rel);
			wrap(R, 'sed', '/usr/bin/sed', 'kill -' + sig + ' $PPID\n');
			r = remove(R, rel);
			c = calls(R);
			ok(sprintf('%s: so does one ended by SIG%s', rel, sig), r.post != null && r.post.rc != 0 &&
				first(c, 'lock -u /var/lock/group') > first(c, 'sed ') &&
				first(c, 'lock -u /var/lock/passwd') > first(c, 'lock -u /var/lock/group'), [ r, c ]);
		}

		// The user's line that cannot be taken out of passwd: its shadow line
		// and its group stay with it (the group's id is not freed while the
		// user still names it), and the postrm fails naming passwd.
		R = running_router(rel);
		writefile(R + '/bin/sed', '#!/bin/sh\nfor a; do f="$a"; done\n' +
			'[ "$f" = "' + R + '/cfg/passwd" ] && exit 1\nexec /usr/bin/sed "$@"\n');
		chmod(R + '/bin/sed', 0o755);
		r = remove(R, rel);
		ok(rel + ': passwd that cannot be edited: the user\'s shadow line and its group stay, the postrm fails ' +
			'naming passwd', r.post != null && r.post.rc != 0 && index(r.post.out, R + '/cfg/passwd') >= 0 &&
			entry(R, 'passwd', 'burrowtun') != null && entry(R, 'shadow', 'burrowtun') != null &&
			entry(R, 'group', 'burrowtun') != null, [ r, readfile(R + '/cfg/shadow'), readfile(R + '/cfg/group') ]);

		// A file that cannot be read is not a file without the user.
		R = running_router(rel);
		writefile(R + '/bin/grep', '#!/bin/sh\ncase "$*" in *"^burrowtun:"*) exit 2 ;; esac\nexec /usr/bin/grep "$@"\n');
		chmod(R + '/bin/grep', 0o755);
		r = remove(R, rel);
		ok(rel + ': a user database that cannot be read fails the postrm, naming the file, and leaves the user',
			r.post != null && r.post.rc != 0 && index(r.post.out, R + '/cfg/passwd') >= 0 &&
			entry(R, 'passwd', 'burrowtun') != null, r);
		// The group file alone that cannot be read: the user goes, the group
		// may be left, and that is said and fails the postrm.
		R = running_router(rel);
		writefile(R + '/bin/grep', '#!/bin/sh\nfor a; do f="$a"; done\n' +
			'case "$*" in *"^burrowtun:"*) [ "$f" = "' + R + '/cfg/group" ] && exit 2 ;; esac\n' +
			'exec /usr/bin/grep "$@"\n');
		chmod(R + '/bin/grep', 0o755);
		r = remove(R, rel);
		ok(rel + ': a group file that cannot be read fails the postrm, naming it; the user goes, the group stays',
			r.post != null && r.post.rc != 0 && index(r.post.out, R + '/cfg/group') >= 0 &&
			entry(R, 'passwd', 'burrowtun') == null && entry(R, 'group', 'burrowtun') != null, r);

		// A burrowtun user and group made by hand before the install, and
		// another account whose primary group it is: the package keeps
		// them as they are, and its removal takes the user and leaves the
		// group that account still uses, saying so, without failing.
		R = mkroot();
		writefile(R + '/cfg/passwd', BASE_PASSWD + 'burrowtun:x:40000:32768:Handmade:/srv/engine:/bin/false\n' +
			'media:x:40002:32768:Media:/srv/media:/bin/false\n');
		writefile(R + '/cfg/group', BASE_GROUP + 'burrowtun:x:32768:\n');
		writefile(R + '/cfg/shadow', BASE_SHADOW + 'burrowtun:!:0:0:99999:7:::\nmedia:!:0:0:99999:7:::\n');
		install(R, rel);
		r = remove(R, rel);
		ok(rel + ': a group another account has as its primary group stays, the user goes, and that is said',
			r.post != null && r.post.rc == 0 && entry(R, 'group', 'burrowtun') != null &&
			entry(R, 'group', 'burrowtun')[2] == '32768' && entry(R, 'passwd', 'burrowtun') == null &&
			entry(R, 'passwd', 'media') != null && index(r.post.out, 'media') >= 0, [ r, readfile(R + '/cfg/group') ]);
		// So a group added later does not get that account's gid.
		writefile(R + '/allocate-group.sh', '#!/bin/sh\n. "' + R + '/functions.sh"\ngroup_add_next outsider\n');
		pm_step(R, '', R + '/allocate-group.sh', '');
		let o = entry(R, 'group', 'outsider');
		ok(rel + ': and a group added later does not get that account\'s gid', o != null && o[2] != '32768',
			readfile(R + '/cfg/group'));

		// The group names another member: it stays.
		R = running_router(rel);
		let g = entry(R, 'group', 'burrowtun');
		writefile(R + '/cfg/group', replace(readfile(R + '/cfg/group'), join(':', g) + '\n',
			join(':', [ g[0], g[1], g[2], 'burrowtun,media' ]) + '\n'));
		r = remove(R, rel);
		ok(rel + ': a group that names another member stays, the user goes', r.post != null && r.post.rc == 0 &&
			entry(R, 'group', 'burrowtun') != null && entry(R, 'passwd', 'burrowtun') == null &&
			index(r.post.out, 'media') >= 0, [ r, readfile(R + '/cfg/group') ]);

		// Removed and installed again: the user, and both init scripts
		// enabled, are back.
		R = running_router(rel);
		r = remove(R, rel);
		let again = install(R, rel);
		ok(rel + ': installed again after a removal: the user and both init scripts are back', r.post != null &&
			r.post.rc == 0 && again.rc == 0 && engine_user(R) && enabled(R, 'burrow') && enabled(R, 'burrow-tunnel'),
			[ r, again ]);
	}
}
{
	// The old package's postrm on an opkg upgrade, and apk's PKG_UPGRADE.
	for (let how in [ [ '', 'upgrade 0.0.0-r1' ], [ 'PKG_UPGRADE=1', '' ] ]) {
		let R = running_router('24.10');
		let r = pm_step(R, how[0], R + '/opkg/burrow.postrm', how[1]);
		ok(sprintf('the postrm of an upgrade (%s) keeps the user, the run directories and the state',
			how[0] || 'opkg'), r.rc == 0 && entry(R, 'passwd', 'burrowtun') != null &&
			stat(R + '/tmp/burrow-tunnel/pubstate.json') != null && stat(R + '/tmp/burrow') != null &&
			stat(R + '/cfg/burrow/tunnels.json') != null && first(calls(R), 'lock') < 0, calls(R));
	}
}

// ── the core's TUN, with the user the package manager added ──────────────
// A router with an enabled process instance whose tunnel is written: the
// guards' init script publishes the guards, then makes its TUN, owned by
// the engine user, with its address, before netifd (START=20) runs.
const PROC_UCI = {
	burrow: { globals: { '.type': 'globals' },
		pv: { '.type': 'instance', enabled: '1', interface: 'pv_main', tunnel: 'process', provider: 'fakeproc',
			routing_table: 'pv_main' } },
	network: {
		pv_main: { '.type': 'interface', proto: 'none', device: 'pv_main', burrow_tunnel: 'process', vpn_type: 'burrow',
			addresses: [ '172.16.219.2/32' ], ip4table: 'pv_main' },
		ep: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10', route_allowed_ips: '1' } },
	firewall: {}, dhcp: {} };
function boot_guards(R) {
	reset_calls(R);
	unlink(R + '/tun.out');
	return pm_step(R, '', R + '/rc.common', q(R + '/cfg/init.d/burrow-tunnel') + ' boot');
}
for (let rel in RELEASES) {
	let R = mkroot();
	install(R, rel);
	writefile(R + '/uci.json', sprintf('%J', PROC_UCI));
	writefile(R + '/rt_tables', '254\tmain\n101\tpv_main\n');
	for (let d in [ R + '/sys', R + '/sys/class', R + '/sys/class/net', R + '/proc', R + '/proc/sys', R + '/proc/sys/net',
	                R + '/proc/sys/net/ipv6', R + '/proc/sys/net/ipv6/conf' ])
		mkdir(d, 0o755);
	// The guards' publication answered as it is when it succeeds or fails;
	// what it renders is tests/test_publish.uc's.
	writefile(R + '/bin/publish', '#!/bin/sh\necho "publish $* rc=0" >> "' + R + '/calls"\nexit 0\n');
	let r = boot_guards(R);
	let c = calls(R);
	let u = entry(R, 'passwd', 'burrowtun');
	let dev = R + '/sys/class/net/pv_main';
	ok(rel + ': boot: the guards published, then the TUN made by the core', r.rc == 0 &&
		index(c, 'publish boot rc=0') >= 0 && first(c, 'ip tuntap add') > index(c, 'publish boot rc=0') &&
		index(c, 'tun boot rc=0') >= 0, [ r, c, readfile(R + '/tun.out') ]);
	ok(rel + ': boot: as a TUN of the engine user, the user the package manager added',
		index(c, 'ip tuntap add dev pv_main mode tun user burrowtun') >= 0 && u != null &&
		trim(readfile(dev + '/owner') || '') == u[2], [ c, u ]);
	ok(rel + ': boot: with IPv6 off, its MTU, its link up, its address, its rule and its route',
		trim(readfile(R + '/proc/sys/net/ipv6/conf/pv_main/disable_ipv6') || '') == '1' &&
		index(c, 'ip link set dev pv_main mtu 1280') >= 0 && index(c, 'ip link set dev pv_main up') >= 0 &&
		index(c, 'ip -4 addr add 172.16.219.2/32 dev pv_main') >= 0 &&
		index(c, 'ip -4 rule add from 172.16.219.2/32 lookup 101 priority 10000 protocol 211') >= 0 &&
		index(c, 'ip -4 route replace default dev pv_main table 101') >= 0, c);
	ok(rel + ': boot: nothing asked of netifd', !length(filter(c, (l) => match(l, /^(ubus|ifup|ifdown) /))), c);
	upgrade(R, rel, LIST_NOW);
	r = boot_guards(R);
	c = calls(R);
	ok(rel + ': after an upgrade the TUN is still the engine user\'s, taken as it is',
		r.rc == 0 && first(c, 'ip tuntap') < 0 && index(c, 'tun boot rc=0') >= 0, [ c, readfile(R + '/tun.out') ]);
	writefile(R + '/bin/publish', '#!/bin/sh\necho "publish $* rc=1" >> "' + R + '/calls"\nexit 1\n');
	r = boot_guards(R);
	c = calls(R);
	ok(rel + ': boot: guards that could not be published: no TUN is made, and it is logged',
		first(c, 'tun ') < 0 && first(c, 'ip ') < 0 && first(c, 'logger') >= 0, c);
	// A TUN that cannot be made (no address written): burrow-tun says so by
	// its exit, and the init script logs it.
	writefile(R + '/bin/publish', '#!/bin/sh\necho "publish $* rc=0" >> "' + R + '/calls"\nexit 0\n');
	let noaddr = json(sprintf('%J', PROC_UCI));
	delete noaddr.network.pv_main.addresses;
	writefile(R + '/uci.json', sprintf('%J', noaddr));
	r = boot_guards(R);
	c = calls(R);
	ok(rel + ': boot: a TUN that cannot be made: burrow-tun fails, and it is logged',
		index(c, 'tun boot rc=1') >= 0 && first(c, 'logger') > index(c, 'tun boot rc=1'), [ c, readfile(R + '/tun.out') ]);
	writefile(R + '/uci.json', sprintf('%J', PROC_UCI));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL LIFECYCLE TESTS PASSED');
exit(fails ? 1 : 0);
