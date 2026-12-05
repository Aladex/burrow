// SPDX-License-Identifier: MIT
// Stand-in for ucode's 'nl80211' module (ucode-mod-nl80211), for the one
// request burrow makes of it: NL80211_CMD_GET_INTERFACE on a named device,
// whose answer carries the interface type (`iftype`).
//
// Seed it with global.MOCK_NL80211 = { <device>: <NL80211_IFTYPE_* number> }.
// A device that is not listed is not a wireless device: the request fails and
// answers null, as the kernel's does, and error() says why. With
// global.MOCK_NL80211 unset the module cannot be loaded at all, as on a
// router without ucode-mod-nl80211; require() caches a loaded module in
// `modules`, so a test that switches between the two deletes
// modules.nl80211 first.
//
// Not an ES module: burrow loads it with require() at run time, since a
// static import would stop routing.uc from loading on a router without it,
// and require() refuses an ES module.

'use strict';

if (global.MOCK_NL80211 == null)
	die("No module named 'nl80211' could be found");

// The values of the kernel's enums (include/uapi/linux/nl80211.h).
const consts = {
	NL80211_CMD_GET_INTERFACE: 5,
	NL80211_IFTYPE_UNSPECIFIED: 0,
	NL80211_IFTYPE_ADHOC: 1,
	NL80211_IFTYPE_STATION: 2,
	NL80211_IFTYPE_AP: 3,
	NL80211_IFTYPE_AP_VLAN: 4,
	NL80211_IFTYPE_WDS: 5,
	NL80211_IFTYPE_MONITOR: 6,
	NL80211_IFTYPE_MESH_POINT: 7,
	NL80211_IFTYPE_P2P_CLIENT: 8,
	NL80211_IFTYPE_P2P_GO: 9,
	NL80211_IFTYPE_P2P_DEVICE: 10,
	NL80211_IFTYPE_OCB: 11,
	NL80211_IFTYPE_NAN: 12
};

let last_error = null;

function request(cmd, flags, msg) {
	last_error = null;
	if (cmd != consts.NL80211_CMD_GET_INTERFACE || type(msg) != 'object' || type(msg.dev) != 'string') {
		last_error = 'Invalid argument';
		return null;
	}
	let t = (global.MOCK_NL80211 || {})[msg.dev];
	if (type(t) != 'int') {
		last_error = 'No such device';
		return null;
	}
	return { ifname: msg.dev, iftype: t, wiphy: 0 };
}

function error() {
	let e = last_error;
	last_error = null;
	return e;
}

return { 'const': consts, request, error };
