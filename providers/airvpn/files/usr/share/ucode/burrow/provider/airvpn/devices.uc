// SPDX-License-Identifier: MIT
// The device actions of the account panel: the list as a pure observer,
// adding, renaming, removing and restoring a device. Each write is one
// explicit request the user asked for; nothing is created, renamed or
// deleted on burrow's own account, and no request is retried.

'use strict';

const API = require('burrow.provider.airvpn.api');
const BIND = require('burrow.provider.airvpn.bind');
const SHAPES = require('burrow.provider.airvpn.shapes');

const ACTIONS = SHAPES.ACTIONS;
const STATUSES = SHAPES.STATUSES;
const NAME_MAX = SHAPES.NAME_MAX;
const NAME_TRIES = 3;
const OWN_PREFIX = SHAPES.OWN_PREFIX;

// The hints of the account scope, each an object by device id: a store field
// name may be 64 characters, as an id may.
//   restore_names: the name a marked device had before the marking one.
//   delete_not_sent: the proof which offers Restore. The device is marked,
//     and no deletion of it has been asked for. It is written before the
//     marking name is and checked; it is taken away, checked, just before a
//     deletion is asked for; and it is put back only when the attempt which
//     asked had it when it asked and was refused outright. It is the one
//     thing which offers Restore: without it there is none, whatever else
//     the store does or does not hold, and a refusal of a later Remove is no
//     proof about an earlier one.
const RESTORE_NAMES = 'restore_names';
const NOT_SENT = 'delete_not_sent';
const HINTS = [ RESTORE_NAMES, NOT_SENT ];

const NO_LIST = 'the service sent no device list';

function fail(code, message, retry_after) {
	return API.fail(code, message, retry_after);
}

// A refusal of an action in burrow's own words. The class tells a refusal
// (the service answered) from a lost answer (the action may have been done);
// the other classes keep the transport's own words.
function own(r, words) {
	if (type(r) != 'object' || type(r.error) != 'object')
		return fail('provider', 'the service did not answer as expected');
	if (r.error.code == 'network')
		return fail('network', words.lost);
	if (r.error.code == 'provider')
		return fail('provider', words.refused);
	return BIND.quiet(r, 'device action');
}

// The class of a failed answer. The client answers "not found" in a shape
// of its own, { not_found: true }, which carries no error object.
function class_of(r) {
	if (type(r) == 'object' && r.not_found === true)
		return 'not_found';
	if (type(r) == 'object' && type(r.error) == 'object' && type(r.error.code) == 'string')
		return r.error.code;
	return 'provider';
}

function logged_in(ctx) {
	let key = API.session(ctx);
	return (key != null) ? { ok: true, key: key } : fail('not_logged_in', 'sign in first');
}

// The device list as the panel and the actions see it: one request, then
// each device with what burrow needs of it. An answer of another shape says
// nothing about the account and is refused, never read as an account without
// devices.
function listing(ctx, key) {
	let r = API.get(ctx, 'devices', {}, key);
	if (!r.ok)
		return BIND.quiet(r, 'device list');
	let raw = API.device_list(r);
	if (raw == null)
		return fail('provider', NO_LIST);
	let devices = [];
	for (let d in raw) {
		if (match(d.id, BIND.DEVICE_ID_RE) == null)
			continue;
		push(devices, { id: d.id, name: (type(d.name) == 'string') ? d.name : '',
			status: (index(values(STATUSES), d.status) >= 0) ? d.status : 'other' });
	}
	return { ok: true, devices: devices };
}

function live_of(devices) {
	return filter(devices, function(d) { return d.status != STATUSES.deleted; });
}

function device_of(devices, id) {
	for (let d in devices)
		if (d.id == id)
			return d;
	return null;
}

function named(devices, name, except) {
	for (let d in devices)
		if (d.id != except && d.status != STATUSES.deleted && d.name == name)
			return d;
	return null;
}

// The instance which holds a device, or null; undefined when the store
// cannot be read.
function holder_of(regs, id) {
	if (type(regs) != 'array')
		return undefined;
	for (let h in regs)
		if (type(h) == 'object' && h.id === id && type(h.instance) == 'string')
			return h.instance;
	return null;
}

function hints(ctx, field) {
	let h = ctx.secrets.get(field);
	return (type(h) == 'object') ? h : {};
}

// Hints name devices which are on the account. A write which has just read
// the list drops the hints of the devices which are no longer on it (their
// deletion was executed), so the two stay bounded by the account's devices.
// A store which will not have that is no reason to stop the write.
function prune(ctx, devices) {
	for (let field in HINTS) {
		let h = hints(ctx, field), changed = false;
		for (let id in keys(h)) {
			let d = device_of(devices, id);
			if (d != null && d.status != STATUSES.deleted)
				continue;
			delete h[id];
			changed = true;
		}
		if (changed)
			ctx.secrets.set(field, h);
	}
}

function devices_detail(ctx) {
	let s = logged_in(ctx);
	if (!s.ok)
		return s;
	let regs = ctx.account_registrations();
	if (type(regs) != 'array')
		return fail('provider', 'the registration store cannot be read');
	let l = listing(ctx, s.key);
	if (!l.ok)
		return l;
	let not_sent = hints(ctx, NOT_SENT), devices = [];
	for (let d in live_of(l.devices)) {
		let removing = SHAPES.is_removing(d.name);
		push(devices, { id: d.id, name: d.name, status: d.status,
			name_unique: named(l.devices, d.name, d.id) == null,
			used_by: holder_of(regs, d.id),
			removing: removing,
			// Restore is offered only on the proof that no deletion of the
			// device has been asked for; without the hint the device stays as
			// it is.
			restorable: removing && not_sent[d.id] === true });
	}
	return { ok: true, devices: devices };
}

function list_devices(ctx) {
	let s = logged_in(ctx);
	if (!s.ok)
		return s;
	let l = listing(ctx, s.key);
	if (!l.ok)
		return l;
	return { ok: true, devices: map(live_of(l.devices), function(d) { return { id: d.id, name: d.name }; }) };
}

// A name burrow gives a device of its own: burrow- and six hex digits.
function own_name(ctx) {
	let raw = ctx.random(3);
	return (type(raw) == 'string' && length(raw) == 3) ? OWN_PREFIX + hexenc(raw) : null;
}

function cap_message() {
	return sprintf('the account has %d devices, AirVPN\'s maximum; remove one first', SHAPES.CAP);
}

const NOT_CONFIRMED = 'AirVPN did not confirm the new device. Reload the list in a minute; ' +
	'if a device appeared, it is yours to use or remove.';

// The two outcomes of an action whose answer did not come back as wanted.
function words_for(lost, refused) {
	return { lost: lost, refused: refused };
}

// A name the user gives or an instance form asks for: 1 to 64 printable characters on one line.
function valid_name(name) {
	if (type(name) != 'string' || !API.plain(name) || !length(trim(name)) || length(name) > NAME_MAX)
		return false;
	for (let i = 0; i < length(name); i++)
		if (ord(name, i) < 0x20 || ord(name, i) > 0x7e)
			return false;
	return true;
}

// The name asked for, or with -2, -3 ... after it when another device of the
// account has it, cut so that it stays within NAME_MAX. No candidate may be
// a name which marks a device as being removed: "burrow-removing" taken
// would give "burrow-removing-2", so a suffix which would make one is
// joined with "_" instead ("burrow-removing_2"). An account has at most CAP
// devices, so one of CAP + 1 names is free.
function free_name(devices, base) {
	let cut = function(suffix) { return substr(base, 0, NAME_MAX - length(suffix)) + suffix; };
	for (let n = 1; n <= SHAPES.CAP + 1; n++) {
		let name = cut((n == 1) ? '' : '-' + n);
		if (SHAPES.is_removing(name))
			name = cut('_' + n);
		if (!SHAPES.is_removing(name) && named(devices, name, null) == null)
			return name;
	}
	return null;
}

// `args.name`, when given, is the name the device is to have (an instance
// form names it after its instance); without it the name is one of burrow's
// own from the router's randomness.
function create_device(ctx, args) {
	let s = logged_in(ctx);
	if (!s.ok)
		return s;
	let wanted = (type(args) == 'object') ? args.name : null;
	if (wanted === '')
		wanted = null;
	if (wanted != null && (!valid_name(wanted) || trim(wanted) != wanted || SHAPES.is_removing(wanted)))
		return fail('invalid_input', sprintf('a device name is 1 to %d printable characters on one line, ' +
			'not starting with "%s"', NAME_MAX, SHAPES.REMOVING));
	// A name of burrow's own needs the router's randomness; without it
	// nothing is asked.
	let name = (wanted == null) ? own_name(ctx) : wanted;
	if (name == null)
		return fail('provider', 'no randomness could be had for the device\'s name; try again');
	let l = listing(ctx, s.key);
	if (!l.ok)
		return l;
	prune(ctx, l.devices);
	if (length(live_of(l.devices)) >= SHAPES.CAP)
		return fail('provider', cap_message());
	if (wanted != null)
		name = free_name(l.devices, wanted);
	else {
		let candidate = name;
		for (let i = 1; i < NAME_TRIES && named(l.devices, candidate, null) != null; i++) {
			candidate = own_name(ctx);
			if (candidate == null)
				return fail('provider', 'no randomness could be had for the device\'s name; try again');
		}
		name = candidate;
	}
	if (name == null || named(l.devices, name, null) != null)
		return fail('provider', 'no free name could be found for the new device; try again');
	// One request, never another: the device may exist even without an answer.
	let r = API.send(ctx, SHAPES.action(ACTIONS.add), s.key);
	if (!r.ok) {
		let code = class_of(r);
		if (code == 'network')
			return fail('provider', NOT_CONFIRMED);
		// "Not found" is an answer of the service too: a refusal.
		if (code == 'provider' || code == 'not_found') {
			// A refusal may be the cap, which the list shows.
			let again = listing(ctx, s.key);
			if (again.ok && length(live_of(again.devices)) >= SHAPES.CAP)
				return fail('provider', cap_message());
			return fail('provider', 'the service refused to add the device; add it in the Client Area ' +
				'or try again later');
		}
		return BIND.quiet(r, 'device action');
	}
	let id = (type(r.json) == 'object') ? r.json[SHAPES.FIELDS.id] : null;
	if (type(id) != 'string' || match(id, BIND.DEVICE_ID_RE) == null)
		return fail('provider', NOT_CONFIRMED);
	// The new device starts under the service's own name; it is named now,
	// and a refusal of that is reported, not retried.
	let m = API.send(ctx, SHAPES.action(ACTIONS.modify, id, name), s.key);
	if (m.ok)
		return { ok: true, id: id, name: name, renamed: true,
			message: 'AirVPN is creating the device; reload the list in a minute' };
	return { ok: true, id: id, name: name, renamed: false, reason: class_of(m),
		message: 'the device was created but could not be named; rename it in the Client Area ' +
			'before using it' };
}

function rename_device(ctx, args) {
	let s = logged_in(ctx);
	if (!s.ok)
		return s;
	let id = (type(args) == 'object') ? args.id : null, name = (type(args) == 'object') ? args.name : null;
	if (!valid_name(name))
		return fail('invalid_input', sprintf('a device name is 1 to %d printable characters on one line', NAME_MAX));
	if (type(id) != 'string' || match(id, BIND.DEVICE_ID_RE) == null)
		return fail('invalid_input', 'not a device id');
	let l = listing(ctx, s.key);
	if (!l.ok)
		return l;
	let d = device_of(l.devices, id);
	if (d == null || d.status == STATUSES.deleted)
		return fail('invalid_input', 'the device is no longer on the account; reload the list');
	if (d.status == STATUSES.create)
		return fail('invalid_input', 'AirVPN is still creating this device; try again when it is ready');
	// The marking name is burrow's: it goes on and off only with a removal,
	// and a device which carries it is known as marked whatever follows it.
	if (SHAPES.is_removing(d.name))
		return fail('invalid_input', 'this device is being removed from your AirVPN account; restore it instead ' +
			'of renaming it');
	if (SHAPES.is_removing(name))
		return fail('invalid_input', 'names starting with "' + SHAPES.REMOVING + '" are kept for devices being ' +
			'removed; choose another name');
	if (named(l.devices, name, id) != null)
		return fail('invalid_input', 'another device of the account already has this name');
	let r = API.send(ctx, SHAPES.action(ACTIONS.modify, id, name), s.key);
	if (!r.ok)
		return own(r, words_for('the service could not be reached; reload the list to see whether the ' +
			'device was renamed', 'the service did not rename the device; try again later or in the Client Area'));
	return { ok: true, id: id, name: name, message: 'the device was renamed' };
}

// Remove a device in the two steps the service needs: first the name which
// marks it as being removed, confirmed by the list, then the deletion. The
// name it had is kept for Restore, which is offered only while the proof
// stands that no deletion of the device has been asked for.
function remove_device(ctx, id) {
	let s = logged_in(ctx);
	if (!s.ok)
		return s;
	if (type(id) != 'string' || match(id, BIND.DEVICE_ID_RE) == null)
		return fail('invalid_input', 'not a device id');
	let regs = ctx.account_registrations();
	if (type(regs) != 'array')
		return fail('provider', 'the registration store cannot be read; nothing was removed');
	let holder = holder_of(regs, id);
	if (holder != null)
		return fail('invalid_input', sprintf('device %s is used by instance %s', id, holder));
	let l = listing(ctx, s.key);
	if (!l.ok)
		return l;
	prune(ctx, l.devices);
	let d = device_of(l.devices, id);
	if (d == null || d.status == STATUSES.deleted)
		return { ok: true, removed: false, message: 'the device is no longer on the account' };
	if (d.status == STATUSES.create)
		return fail('invalid_input', 'AirVPN is still creating this device; try again when it is ready');
	// Whether no deletion of this device can have been asked for before this
	// attempt: so for a device not marked yet, whose proof this attempt writes
	// before anything is asked; for a marked one only while its proof is in
	// the store.
	let safe = false;
	if (!SHAPES.is_removing(d.name)) {
		let names = hints(ctx, RESTORE_NAMES);
		names[id] = d.name;
		let not_sent = hints(ctx, NOT_SENT);
		not_sent[id] = true;
		if (!ctx.secrets.set(RESTORE_NAMES, names) || !ctx.secrets.set(NOT_SENT, not_sent))
			return fail('provider', 'the device\'s previous name could not be kept; nothing was changed on ' +
				'the account');
		safe = true;
		let m = API.send(ctx, SHAPES.action(ACTIONS.modify, id, SHAPES.marker(id)), s.key);
		if (!m.ok)
			return own(m, words_for('AirVPN did not confirm the name which marks the device as being ' +
				'removed; it was not removed. Reload the list',
				'AirVPN refused the name which marks the device as being removed; it was not removed'));
		let again = listing(ctx, s.key);
		let now = (again.ok) ? device_of(again.devices, id) : null;
		if (now == null || !SHAPES.is_removing(now.name))
			return fail('provider', 'AirVPN did not confirm the name which marks the device as being ' +
				'removed; it was not removed. Reload the list');
	} else
		safe = (hints(ctx, NOT_SENT)[id] === true);
	// The deletion is asked for now, so from here on it may have been
	// accepted: the proof goes first, and nothing is asked if it cannot go.
	// The write is made whatever the read showed. A read which failed looks
	// like no proof at all, and skipping the write then would leave a proof
	// in the store which the store gives back once it reads again. The
	// store reads the file again under its lock before it writes
	// and refuses when it cannot, so a store which cannot be read sends
	// nothing; one which reads again by then loses the proof, and with a
	// failed read the other devices' proofs too, which only takes their
	// Restore away.
	let not_sent = hints(ctx, NOT_SENT);
	delete not_sent[id];
	if (!ctx.secrets.set(NOT_SENT, not_sent))
		return fail('provider', 'the removal could not be recorded; the device was not removed. Try again');
	let r = API.send(ctx, SHAPES.action(ACTIONS.delete, id), s.key);
	if (r.ok)
		return { ok: true, removed: true, message: 'AirVPN removes the device shortly; reload the list in a minute' };
	let code = class_of(r);
	// The device left the account between the list and the deletion: there
	// is nothing to remove, and its proof is gone already.
	if (code == 'not_found')
		return { ok: true, removed: false, message: 'the device is no longer on the account' };
	if (code == 'network')
		return fail('provider', 'AirVPN did not confirm the removal; reload the list in a minute');
	if (code != 'provider' && code != 'rate_limited' && code != 'session_expired' && code != 'busy')
		return BIND.quiet(r, 'device action');
	// Refused outright, so not accepted by this attempt. The proof comes back
	// only when no earlier attempt could have asked: absence is never proof.
	if (safe) {
		not_sent = hints(ctx, NOT_SENT);
		not_sent[id] = true;
		ctx.secrets.set(NOT_SENT, not_sent);
	}
	if (code == 'provider')
		return fail('provider', 'AirVPN did not confirm the removal; reload the list in a minute');
	return BIND.quiet(r, 'device action');
}

// Give a device whose deletion was never asked for its name back.
function restore_device(ctx, args) {
	let s = logged_in(ctx);
	if (!s.ok)
		return s;
	let id = (type(args) == 'object') ? args.id : null;
	if (type(id) != 'string' || match(id, BIND.DEVICE_ID_RE) == null)
		return fail('invalid_input', 'not a device id');
	let l = listing(ctx, s.key);
	if (!l.ok)
		return l;
	let d = device_of(l.devices, id);
	if (d == null || d.status == STATUSES.deleted)
		return fail('invalid_input', 'the device is no longer on the account; reload the list');
	prune(ctx, l.devices);
	if (!SHAPES.is_removing(d.name))
		return fail('invalid_input', 'this device is not being removed; there is nothing to restore');
	if (hints(ctx, NOT_SENT)[id] !== true)
		return fail('invalid_input', 'the removal of this device may already have been accepted; it cannot be ' +
			'restored here');
	// The name it had, unless another device has it now or it cannot be used;
	// then one of burrow's own.
	let kept = hints(ctx, RESTORE_NAMES)[id];
	let name = (type(kept) == 'string' && valid_name(kept) && !SHAPES.is_removing(kept) &&
		named(l.devices, kept, id) == null) ? kept : own_name(ctx);
	if (name == null)
		return fail('provider', 'no name could be had for the device; try again');
	let r = API.send(ctx, SHAPES.action(ACTIONS.modify, id, name), s.key);
	if (!r.ok)
		return own(r, words_for('the service could not be reached; reload the list to see whether the ' +
			'device was named back', 'the service did not give the device its name back; try again later or in ' +
			'the Client Area'));
	let names = hints(ctx, RESTORE_NAMES), not_sent = hints(ctx, NOT_SENT);
	delete names[id];
	delete not_sent[id];
	ctx.secrets.set(RESTORE_NAMES, names);
	ctx.secrets.set(NOT_SENT, not_sent);
	return { ok: true, id: id, name: name, message: 'the device was named back; it can be used again' };
}

return {
	ACTIONS, METHOD: SHAPES.METHOD, STATUSES, CAP: SHAPES.CAP, NAME_MAX, NAME_TRIES, OWN_PREFIX,
	REMOVING: SHAPES.REMOVING, RESTORE_NAMES, NOT_SENT, HINTS,
	devices_detail, list_devices, create_device, rename_device, remove_device, restore_device
};
