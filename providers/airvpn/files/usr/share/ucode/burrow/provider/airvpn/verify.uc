// SPDX-License-Identifier: MIT
// Prove that a generated configuration belongs to the selected device. The
// private key crosses into wg pubkey only on stdin; no key material is logged.

'use strict';

const C = require('burrow.contract');
const API = require('burrow.provider.airvpn.api');
const SERVERS = require('burrow.provider.airvpn.servers');

function other_device() {
	return { error: 'other_device' };
}

function verify(ctx, device, conf) {
	if (type(conf) != 'object' || type(device) != 'object')
		return API.fail('invalid_input', 'a device and a parsed configuration are required');
	if (conf.public_key != SERVERS.SERVER_KEY)
		return other_device();
	if (!C.is_wg_key(conf.private_key) || !C.is_wg_key(device.wireguard_public_key) ||
	    !C.is_ip(device.wireguard_ipv4) || type(conf.addresses) != 'array' || !length(conf.addresses))
		return API.fail('provider', 'the device record or configuration lacks usable WireGuard data');
	let derived = ctx.exec([ 'wg', 'pubkey' ], conf.private_key);
	if (type(derived) != 'object' || derived.code != 0)
		return API.fail('provider', 'wg pubkey could not derive the configuration\'s public key');
	if (trim(derived.stdout) != device.wireguard_public_key)
		return other_device();
	if (split(conf.addresses[0], '/')[0] != device.wireguard_ipv4)
		return other_device();
	if (device.wireguard_ipv6 != null && device.wireguard_ipv6 != '' &&
	    (length(conf.addresses) < 2 || split(conf.addresses[1], '/')[0] != device.wireguard_ipv6))
		return other_device();
	return { ok: true };
}

return { verify };
