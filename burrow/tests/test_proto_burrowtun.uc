#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The netifd protocol handler of a process tunnel (lib/netifd/proto/
// burrowtun.sh), run with sh the way netifd sources it, against a stand-in of
// netifd's shell library that records every call, a fake `ip` and a relocated
// /etc/passwd, /sys and /proc. Run via tests/run.sh.
//
// What it must do: create a persistent TUN owned by the engine user (or take
// one that already is exactly that), disable IPv6 on it, set its MTU and
// bring it up as root, then hand netifd the /32, the default route when the
// far-end section asks for it and the host dependency on the endpoint. Any
// step that fails reports its code and blocks the restart, and nothing of
// the update is sent. Teardown removes nothing.

'use strict';

import { readfile, writefile, mkdir, popen, unlink, stat } from 'fs';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

const HERE = getenv('PVT_TESTS');
const HANDLER = HERE + '/../files/lib/netifd/proto/burrowtun.sh';
const RUN = getenv('BURROW_RUN_DIR') + '/proto-burrowtun';
let seq = 0;

function sh_quote(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
}

// netifd's shell library, reduced to recording what the handler asks of it.
// The interface's options come in as PVT_JSON_<name>, the network config's
// sections as PVT_SECTIONS (names), PVT_T_<section> (type) and
// PVT_C_<section>_<option>.
const LIB = `
log() { echo "$*" >> "$PVT_LOG"; }
proto_init_update() { log "proto_init_update $*"; }
proto_add_ipv4_address() { log "proto_add_ipv4_address $*"; }
proto_add_ipv4_route() { log "proto_add_ipv4_route $*"; }
proto_add_ipv6_route() { log "proto_add_ipv6_route $*"; }
proto_add_host_dependency() { log "proto_add_host_dependency $*"; }
proto_send_update() { log "proto_send_update $*"; }
proto_notify_error() { log "proto_notify_error $*"; }
proto_block_restart() { log "proto_block_restart $*"; }
proto_config_add_array() { log "config_add_array $*"; }
proto_config_add_int() { log "config_add_int $*"; }
proto_config_add_string() { log "config_add_string $*"; }
json_get_values() { eval "$1=\\"\\$PVT_JSON_$2\\""; }
json_get_vars() { for v in "$@"; do eval "$v=\\"\\$PVT_JSON_$v\\""; done; }
config_load() { :; }
config_foreach() {
	for s in $PVT_SECTIONS; do
		eval "t=\\$PVT_T_$s"
		[ "$t" = "$2" ] && "$1" "$s"
	done
	return 0
}
config_get() { eval "$1=\\"\\\${PVT_C_$2_$3:-$4}\\""; }
config_get_bool() {
	local v
	eval "v=\\"\\\${PVT_C_$2_$3:-$4}\\""
	case "$v" in 1|on|true|yes|enabled) v=1 ;; *) v=0 ;; esac
	eval "$1=$v"
}
`;

// `ip`: records its arguments; `tuntap add` makes the device appear in the
// relocated /sys and /proc the way the kernel would, owned by the named
// user's uid. PVT_IP_FAIL names an argument string that fails.
const IP = `#!/bin/sh
echo "ip $*" >> "$PVT_LOG"
[ -n "$PVT_IP_FAIL" ] && [ "$*" = "$PVT_IP_FAIL" ] && exit 1
if [ "$1 $2" = "tuntap add" ]; then
	dev=$4
	user=$8
	uid=$(grep "^$user:" "$BURROW_TEST_ROOT/etc/passwd" | cut -d: -f3)
	mkdir -p "$BURROW_TEST_ROOT/sys/class/net/$dev"
	echo 0x1801 > "$BURROW_TEST_ROOT/sys/class/net/$dev/tun_flags"
	echo "\${uid:--1}" > "$BURROW_TEST_ROOT/sys/class/net/$dev/owner"
	# A kernel without IPv6 has no per-device controls to create.
	if [ -d "$BURROW_TEST_ROOT/proc/sys/net/ipv6" ]; then
		mkdir -p "$BURROW_TEST_ROOT/proc/sys/net/ipv6/conf/$dev"
		echo 0 > "$BURROW_TEST_ROOT/proc/sys/net/ipv6/conf/$dev/disable_ipv6"
	fi
fi
exit 0
`;

// One run of the handler. w: { action, config, json: {}, sections: [ { name,
// type, opts } ], passwd, devices: { name: { tun, flags, owner, sysctl:
// false to leave the device's sysctl directory out } }, no_ipv6: true for a
// system without IPv6 at all (no /proc/sys/net/ipv6), ip_fail }.
// Returns { rc, log: [ lines ], root }.
function run_handler(w) {
	let dir = sprintf('%s/%d', RUN, ++seq);
	let root = dir + '/root';
	for (let d in [ RUN, dir, dir + '/bin', root, root + '/etc', root + '/sys', root + '/sys/class',
		root + '/sys/class/net', root + '/proc', root + '/proc/sys', root + '/proc/sys/net',
		root + '/proc/sys/net/ipv6', root + '/proc/sys/net/ipv6/conf' ])
		mkdir(d);
	writefile(root + '/etc/passwd', (w.passwd != null) ? w.passwd
		: 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:427:burrowtun:/var:/bin/false\n');
	for (let name, d in (w.devices || {})) {
		mkdir(root + '/sys/class/net/' + name);
		// tun_flags as the kernel shows it: IFF_TUN 0x1, IFF_TAP 0x2,
		// IFF_MULTI_QUEUE 0x100, IFF_PERSIST 0x800, IFF_NO_PI 0x1000.
		if (d.tun)
			writefile(root + '/sys/class/net/' + name + '/tun_flags', (d.flags || '0x1801') + '\n');
		if (d.owner != null)
			writefile(root + '/sys/class/net/' + name + '/owner', d.owner + '\n');
		if (d.sysctl !== false) {
			mkdir(root + '/proc/sys/net/ipv6/conf/' + name);
			writefile(root + '/proc/sys/net/ipv6/conf/' + name + '/disable_ipv6', '0\n');
		}
	}
	if (w.no_ipv6)
		popen('rm -rf ' + sh_quote(root + '/proc/sys/net/ipv6')).close();
	writefile(dir + '/bin/ip', IP);
	popen('chmod 0755 ' + sh_quote(dir + '/bin/ip')).close();
	writefile(dir + '/lib.sh', LIB);
	let env = [
		'PATH=' + dir + '/bin:' + getenv('PATH'),
		'PVT_LOG=' + dir + '/log',
		'BURROW_TEST_ROOT=' + root,
		'INCLUDE_ONLY=1',
		'PVT_IP_FAIL=' + (w.ip_fail || '')
	];
	for (let k, v in (w.json || {}))
		push(env, 'PVT_JSON_' + k + '=' + v);
	let names = [];
	for (let s in (w.sections || [])) {
		push(names, s.name);
		push(env, 'PVT_T_' + s.name + '=' + s.type);
		for (let k, v in s.opts)
			push(env, 'PVT_C_' + s.name + '_' + k + '=' + v);
	}
	push(env, 'PVT_SECTIONS=' + join(' ', names));
	writefile(dir + '/log', '');
	let body = w.body || sprintf('proto_burrowtun_%s %s', w.action || 'setup', sh_quote(w.config || 'pv_main'));
	let script = sprintf('. %s\n. %s\n%s\n', sh_quote(dir + '/lib.sh'), sh_quote(HANDLER), body);
	writefile(dir + '/run.sh', script);
	let cmd = 'env ' + join(' ', map(env, sh_quote)) + ' sh ' + sh_quote(dir + '/run.sh') + ' 2>&1; echo "rc=$?"';
	let p = popen(cmd);
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	let log = filter(split(readfile(dir + '/log') || '', '\n'), (l) => l != '');
	return { rc: m ? int(m[1]) : -1, log: log, root: root, out: out };
}

function has(log, line) {
	return index(log, line) >= 0;
}
function pos(log, line) {
	return index(log, line);
}
function proto_calls(log) {
	return filter(log, (l) => index(l, 'proto_') == 0);
}

const FAR = { name: 'far', type: 'burrowtun_pv_main',
	opts: { interface: 'pv_main', endpoint_host: '192.0.2.10', route_allowed_ips: '1' } };
const JSON = { addresses: '172.16.219.2/32', mtu: '1280', tunlink: 'wan' };

// ── a fresh setup ────────────────────────────────────────────────────────
{
	let r = run_handler({ json: JSON, sections: [ FAR ] });
	ok('setup succeeds', r.rc == 0, r.out);
	ok('the TUN is created persistent and owned by the engine user',
		has(r.log, 'ip tuntap add dev pv_main mode tun user burrowtun'), r.log);
	ok('IPv6 is disabled on it',
		trim(readfile(r.root + '/proc/sys/net/ipv6/conf/pv_main/disable_ipv6') || '') == '1');
	ok('root sets its MTU', has(r.log, 'ip link set dev pv_main mtu 1280'), r.log);
	ok('and brings it up', has(r.log, 'ip link set dev pv_main up'), r.log);
	ok('netifd gets exactly the /32, the default route, the host dependency, then the update',
		proto_calls(r.log) == null ? false : join('|', proto_calls(r.log)) == join('|', [
			'proto_init_update pv_main 1',
			'proto_add_ipv4_address 172.16.219.2 32',
			'proto_add_ipv4_route 0.0.0.0 0',
			'proto_add_host_dependency pv_main 192.0.2.10 wan',
			'proto_send_update pv_main' ]), proto_calls(r.log));
	ok('the device is ready before netifd is told anything',
		pos(r.log, 'ip link set dev pv_main up') < pos(r.log, 'proto_init_update pv_main 1'), r.log);
	ok('no IPv6 route', !length(filter(r.log, (l) => index(l, 'proto_add_ipv6_route') == 0)), r.log);
}

// Without route_allowed_ips: no default route; without an MTU, none is set;
// without a tunlink the dependency is on the endpoint alone.
{
	let far = { name: 'far', type: 'burrowtun_pv_main', opts: { interface: 'pv_main', endpoint_host: '192.0.2.10' } };
	let r = run_handler({ json: { addresses: '172.16.219.3' }, sections: [ far ] });
	ok('a far end that does not route: setup succeeds', r.rc == 0, r.out);
	ok('and no default route is added', !length(filter(r.log, (l) => index(l, 'proto_add_ipv4_route') == 0)), r.log);
	ok('an address written without a prefix is the /32', has(r.log, 'proto_add_ipv4_address 172.16.219.3 32'), r.log);
	ok('no MTU is set when none is configured', !length(filter(r.log, (l) => index(l, ' mtu ') >= 0)), r.log);
	ok('the dependency names no tunlink', has(r.log, 'proto_add_host_dependency pv_main 192.0.2.10 '), r.log);
}

// The far end is the section of this interface: another interface's section
// of the same type is not read, and the first matching one is.
{
	let other = { name: 'other', type: 'burrowtun_pv_main',
		opts: { interface: 'pv_else', endpoint_host: '198.51.100.1', route_allowed_ips: '1' } };
	let second = { name: 'second', type: 'burrowtun_pv_main',
		opts: { interface: 'pv_main', endpoint_host: '198.51.100.2' } };
	let r = run_handler({ json: JSON, sections: [ other, FAR, second ] });
	ok('the far end is the first section that names the interface',
		has(r.log, 'proto_add_host_dependency pv_main 192.0.2.10 wan'), r.log);
}

// ── an existing device ───────────────────────────────────────────────────
{
	let r = run_handler({ json: JSON, sections: [ FAR ], devices: { pv_main: { tun: true, owner: 427 } } });
	ok('a TUN that is already ours is taken as it is', r.rc == 0 &&
		!length(filter(r.log, (l) => index(l, 'ip tuntap') == 0)), r.log);
	ok('and still gets IPv6 disabled and is brought up',
		trim(readfile(r.root + '/proc/sys/net/ipv6/conf/pv_main/disable_ipv6') || '') == '1' &&
		has(r.log, 'ip link set dev pv_main up'), r.log);
}
for (let c in [
	[ 'a device of that name that is not a TUN', { tun: false, owner: 427 } ],
	[ 'a TUN owned by another user', { tun: true, owner: 1000 } ],
	[ 'a TUN owned by nobody', { tun: true, owner: -1 } ],
	[ 'a TUN whose owner cannot be read', { tun: true } ],
	[ 'a persistent TAP of the engine user', { tun: true, flags: '0x1802', owner: 427 } ],
	[ 'a TUN that is not persistent', { tun: true, flags: '0x1001', owner: 427 } ],
	[ 'a multiqueue TUN', { tun: true, flags: '0x1901', owner: 427 } ],
	[ 'flags that are no number', { tun: true, flags: 'zz', owner: 427 } ],
	[ 'a persistent device that is neither TUN nor TAP', { tun: true, flags: '0x1800', owner: 427 } ],
	[ 'flags not in the kernel\'s hex form', { tun: true, flags: '6145', owner: 427 } ],
	[ 'flags with junk after the hex digits', { tun: true, flags: '0x1801g', owner: 427 } ]
]) {
	let r = run_handler({ json: JSON, sections: [ FAR ], devices: { pv_main: c[1] } });
	ok(c[0] + ': refused as FOREIGN_DEVICE', r.rc != 0 && has(r.log, 'proto_notify_error pv_main FOREIGN_DEVICE') &&
		has(r.log, 'proto_block_restart pv_main'), r.log);
	ok(c[0] + ': and nothing is changed or sent', !length(filter(r.log, (l) => index(l, 'ip ') == 0)) &&
		!has(r.log, 'proto_init_update pv_main 1') && !has(r.log, 'proto_send_update pv_main'), r.log);
}

// ── every failing step stops the setup with its code ─────────────────────
for (let c in [
	[ 'no engine user', { passwd: 'root:x:0:0:root:/root:/bin/ash\n' }, 'NO_ENGINE_USER' ],
	[ 'an engine user with uid 0', { passwd: 'burrowtun:x:0:0::/var:/bin/false\n' }, 'NO_ENGINE_USER' ],
	[ 'the TUN cannot be created', { ip_fail: 'tuntap add dev pv_main mode tun user burrowtun' }, 'DEVICE_FAILED' ],
	[ 'IPv6 cannot be disabled', { devices: { pv_main: { tun: true, owner: 427, sysctl: false } } },
		'IPV6_NOT_DISABLED' ],
	[ 'the MTU cannot be set', { ip_fail: 'link set dev pv_main mtu 1280' }, 'MTU_FAILED' ],
	[ 'the link cannot be brought up', { ip_fail: 'link set dev pv_main up' }, 'LINK_FAILED' ],
	[ 'no address', { json: { mtu: '1280', tunlink: 'wan' } }, 'NO_ADDRESS' ],
	[ 'an IPv6 address', { json: { addresses: '2001:db8::2/128' } }, 'NO_ADDRESS' ],
	[ 'no far-end section', { sections: [] }, 'NO_ENDPOINT' ]
]) {
	let w = { json: JSON, sections: [ FAR ] };
	for (let k, v in c[1])
		w[k] = v;
	let r = run_handler(w);
	ok(c[0] + ': ' + c[2], r.rc != 0 && has(r.log, 'proto_notify_error pv_main ' + c[2]) &&
		has(r.log, 'proto_block_restart pv_main'), r.log);
	ok(c[0] + ': nothing is sent to netifd', !has(r.log, 'proto_send_update pv_main') &&
		!has(r.log, 'proto_init_update pv_main 1'), r.log);
}

// ── a system without IPv6 ────────────────────────────────────────────────
// A kernel without IPv6, or one booted with ipv6.disable=1, has no
// /proc/sys/net/ipv6 at all: there is nothing to disable, and the IPv4
// tunnel comes up. Where the tree exists, a device control that cannot be
// written still fails (above).
for (let c in [
	[ 'a fresh TUN', {} ],
	[ 'an existing TUN', { devices: { pv_main: { tun: true, owner: 427, sysctl: false } } } ]
]) {
	let w = { json: JSON, sections: [ FAR ], no_ipv6: true };
	for (let k, v in c[1])
		w[k] = v;
	let r = run_handler(w);
	ok('no IPv6 on the system, ' + c[0] + ': setup succeeds', r.rc == 0 && has(r.log, 'proto_send_update pv_main') &&
		!has(r.log, 'proto_notify_error pv_main IPV6_NOT_DISABLED'), r.log);
}

// ── teardown ─────────────────────────────────────────────────────────────
{
	let r = run_handler({ action: 'teardown', json: JSON, sections: [ FAR ],
		devices: { pv_main: { tun: true, owner: 427 } } });
	ok('teardown succeeds', r.rc == 0, r.out);
	ok('and removes nothing: no ip command at all', !length(filter(r.log, (l) => index(l, 'ip ') == 0)), r.log);
	ok('the device is still there', stat(r.root + '/sys/class/net/pv_main') != null);
}

// ── what netifd learns of the protocol ───────────────────────────────────
{
	let r = run_handler({ body: 'proto_burrowtun_init_config; echo "no_device=$no_device available=$available ' +
		'no_proto_task=$no_proto_task"' });
	ok('the protocol owns no device of netifd\'s, is always available and runs no task',
		index(r.out, 'no_device=1 available=1 no_proto_task=1') >= 0, r.out);
	ok('and takes addresses, mtu and tunlink',
		has(r.log, 'config_add_array addresses:list(ipaddr)') && has(r.log, 'config_add_int mtu') &&
		has(r.log, 'config_add_string tunlink'), r.log);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTO HANDLER TESTS PASSED');
exit(fails ? 1 : 0);
