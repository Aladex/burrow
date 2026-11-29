#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Skeleton smoke test: require every backend module and assert the exported
// symbols exist, so the scaffold stays compile-checked from day one. Real
// behavior tests land with the implementation. Run via tests/run.sh.

'use strict';

let ok = true;
function check(label, cond) {
	if (!cond) {
		ok = false;
		printf('FAIL %s\n', label);
	} else {
		printf('ok   %s\n', label);
	}
}

// Expected export tables per module. Keep in sync with the modules' return
// blocks when the implementation fills in.
let modules = {
	'burrow.common': [
		'VERSION', 'DEFAULT_INTERFACE', 'DEFAULT_CACHE_DIR',
		'fetch_status_path', 'cache_lock_path',
		'validate_hop_mode', 'validate_dns_mode', 'validate_ipv6_mode',
		'validate_provider_id', 'iface_ipv6_capable', 'validate_instance',
		'load_settings', 'list_instances', 'cache_file_path', 'log',
		'atomic_write', 'acquire_lock', 'release_lock', 'run'
	],
	'burrow.provider': [
		'load', 'for_instance', 'invoke', 'locate', 'owned_files', 'installed'
	],
	'burrow.instance': [
		'fit', 'provider', 'resolve', 'dns_addresses', 'context', 'call',
		'providers_in_use'
	],
	'burrow.ctx': [
		'make', 'store_path', 'drop_instance_secrets', 'http_request'
	],
	'burrow.registration': [
		'STORE', 'read', 'record', 'forget', 'all', 'ensure', 'renew',
		'unregister', 'renew_at', 'due', 'expired'
	],
	'burrow.cache': [
		'refresh', 'write_fetch_status', 'read_fetch_status', 'build_document',
		'locations_tree', 'trim_relay', 'city_relays', 'pool_relays', 'page_relays',
		'fetch_servers', 'read_cache', 'cache_is_stale', 'write_cache',
		'fetch_and_build'
	],
	'burrow.select': [
		'candidates', 'location_candidates', 'selection_candidates',
		'by_id', 'names', 'pick', 'pick_entry'
	],
	'burrow.apply': [
		'ensure_registration', 'renew_registration', 'current_peer', 'restore_peer',
		'write_relay', 'build_peer',
		'bring_up', 'verify_handshake', 'connect_one', 'apply', 'disconnect',
		'create_instance', 'delete_instance', 'restore_wan_default',
		'write_apply_status', 'read_apply_status', 'apply_running',
		'apply_status_report', 'run_apply', 'start_apply'
	],
	'burrow.rotate': [
		'shuffle', 'current_key', 'plan_candidates', 'read_state', 'record',
		'last_attempt_ts', 'mark_attempt', 'rotate'
	],
	'burrow.routing': [
		'detect', 'enforce', 'reconcile_ipv6', 'ipv6_state',
		'find_wan_zone', 'find_lan_zone',
		'count_user_routes', 'recommend_mtu'
	],
	'burrow.service': [
		'should_refresh', 'should_rotate', 'next_rotation', 'should_recover',
		'watchdog_update', 'watchdog_result_update',
		'should_renew_registration'
	],
	'burrow.status': [
		'status'
	]
};

for (let name in modules) {
	let m = require(name);
	check(name + ' loads', type(m) == 'object');
	if (type(m) != 'object')
		continue;
	for (let sym in modules[name])
		check(sprintf('%s exports %s', name, sym), m[sym] != null);
}

// The provider-specific modules left the core: nothing may still load them.
let gone = false;
try {
	require('burrow.api');
} catch (e) {
	gone = true;
}
check('burrow.api is no longer part of the core', gone);

let common = require('burrow.common');
check('ipv6 modes validate',
	common.validate_ipv6_mode('block') == 'block' &&
	common.validate_ipv6_mode('auto') == 'auto' &&
	common.validate_ipv6_mode('off') == 'off' &&
	common.validate_ipv6_mode('1') == null);
// Which hop modes exist is the provider's to declare; the core only checks
// the shape of the id.
check('hop modes validate',
	common.validate_hop_mode('standard') == 'standard' &&
	common.validate_hop_mode('double') == 'double' &&
	common.validate_hop_mode('secure_core') == 'secure_core' &&
	common.validate_hop_mode('Standard') == null &&
	common.validate_hop_mode('1hop') == null &&
	common.validate_hop_mode('a b') == null &&
	common.validate_hop_mode('') == null);
check('provider ids validate',
	common.validate_provider_id('local') == 'local' &&
	common.validate_provider_id('x') == null &&
	common.validate_provider_id('my_vpn') == null &&
	common.validate_provider_id('Local') == null);
// One cache file per provider, none without one.
let s = { cache_dir: '/tmp/burrow-cache' };
check('the cache file is per provider',
	common.cache_file_path(s, 'local') == '/tmp/burrow-cache/burrow_servers_local.json' &&
	common.cache_file_path(s, null) == null);

exit(ok ? 0 : 1);
