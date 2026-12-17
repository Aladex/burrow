// SPDX-License-Identifier: MIT
// The shapes of the device service which burrow depends on and the live
// service has not confirmed yet: what burrow sends to it, what it reads back
// and the account's limit. Every module takes them from here, so the test on
// the router corrects them in one place.

'use strict';

// The most devices an account may have.
const CAP = 10;

// A device action is one request, carrying these fields.
const ACTIONS = { add: 'add', modify: 'modify', delete: 'delete' };
const METHOD = 'POST';
const FIELDS = { action: 'action', id: 'id', name: 'name' };

// A device's statuses as the service reports them. Anything else is a status
// burrow does not know.
const STATUSES = { ready: 'ready', create: 'create', deleted: 'deleted' };

// What burrow accepts as a name for a device. The service's own limit is not
// known; burrow asks for no more than this.
const NAME_MAX = 64;

// The names burrow gives the devices it adds.
const OWN_PREFIX = 'burrow-';

// The name which marks a device as being removed from the account: burrow's
// prefix and as much of the device's id as a name has room for, the first
// 48 characters (16 + 48 = NAME_MAX). Two devices whose ids begin alike
// share it, so nothing may tell a device by its marking name: a device is
// known by its id alone.
const REMOVING = 'burrow-removing-';

function marker(id) {
	return REMOVING + substr(id, 0, NAME_MAX - length(REMOVING));
}

function is_removing(name) {
	return type(name) == 'string' && substr(name, 0, length(REMOVING)) == REMOVING;
}

// The form of a device action.
function action(kind, id, name) {
	let out = {};
	out[FIELDS.action] = kind;
	if (id != null)
		out[FIELDS.id] = id;
	if (name != null)
		out[FIELDS.name] = name;
	return out;
}

return { CAP, ACTIONS, METHOD, FIELDS, STATUSES, NAME_MAX, OWN_PREFIX, REMOVING, marker, is_removing, action };
