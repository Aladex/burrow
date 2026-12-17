// SPDX-License-Identifier: MIT
// The fake provider whose instances each use a device of their own, the way
// a service's do whose devices the user picks: the instance option `device`
// names it for a first registration, and from then on the device is the
// instance's: a renewal is of the device its earlier registration names,
// whatever the option says then. register_key() refuses without one, refuses a device another
// instance of the account holds a registration for (ctx.account_registrations())
// and, with the device listed by the service, uploads the core's public key
// to that device instead of creating one. The devices are the user's, so
// unregister_key() keeps each one and says so (retained), and the service
// sets no limit on them (device_limit null). Everything else is the fake
// provider's own. The devices the scripted API (fake_api.uc) starts with
// are the test's to give.
//
// Three switches, for runs that must fail or be forgiven on a named check:
// global.FAKE_RENEWAL_DEVICE makes a renewal answer that device instead of
// the instance's (the core refuses one, for a provider of exclusive
// devices); global.FAKE_RENEWAL_ERROR makes a successful renewal carry an
// error as well (not a result the core reads); global.FAKE_UNREGISTER_FAILS
// makes unregister_key() answer a network failure (the core logs it and
// forgets the device all the same).

'use strict';

const base = require('fake_provider');

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function register_key(ctx, key, prev) {
	if (!(type(ctx.instance) == 'string' && length(ctx.instance)))
		return fail('invalid_input', 'this call is about an instance and got an account-wide context');
	// A first registration takes the device the instance's option names; a
	// renewal is of the device the instance holds, the one its earlier
	// registration names, whatever the option says by then: the device is
	// committed with the registration (the core refuses a renewal of another).
	let device = (prev != null && prev.id != null) ? prev.id : ctx.options.device;
	if (device == null || device == '')
		return fail('invalid_input', 'choose a device for this instance');
	device = '' + device;
	// One device, one instance: a registration another instance of the
	// account holds for it refuses it here.
	if (type(ctx.account_registrations) != 'function')
		return fail('provider', 'this core does not say which devices the account holds');
	let held = ctx.account_registrations();
	if (held == null)
		return fail('provider', 'the registration store cannot be read; the device is not registered');
	for (let h in held)
		if (h.id == device && h.instance != ctx.instance)
			return fail('invalid_input', sprintf('device %s is used by instance %s; choose another', device, h.instance));
	// The device as the service lists it: the fake provider's own
	// list_devices(), asked for in the account's context (the context is a
	// plain object, so the instance's becomes the account's by its name).
	let list = base.list_devices({ ...ctx, instance: null });
	if (!list.ok)
		return list;
	if (!length(filter(list.devices, function(d) { return d.id == device; })))
		return fail('invalid_input', sprintf('device %s is not on the account; choose another', device));
	// The core's public key goes onto that device: the fake provider's own
	// upload, which renews the device it is handed.
	let r = base.register_key(ctx, key, { id: device });
	if (prev != null && r.ok === true) {
		if (global.FAKE_RENEWAL_DEVICE != null && global.FAKE_RENEWAL_DEVICE != '')
			r.registration = { ...r.registration, id: '' + global.FAKE_RENEWAL_DEVICE, name: 'device ' + global.FAKE_RENEWAL_DEVICE };
		if (global.FAKE_RENEWAL_ERROR === true)
			r.error = { code: 'provider', message: 'a contradictory success' };
	}
	return r;
}

function unregister_key(ctx, registration) {
	if (!(type(ctx.instance) == 'string' && length(ctx.instance)))
		return fail('invalid_input', 'this call is about an instance and got an account-wide context');
	if (global.FAKE_UNREGISTER_FAILS === true)
		return fail('network', 'the service did not answer');
	// The devices are the user's: this one stays on the account.
	return { ok: true, retained: true,
		message: 'The device stays on the account; remove it there if it is no longer needed.' };
}

function validate_options(opts) {
	let out = base.validate_options(opts);
	if (opts.device != null && opts.device != '' && !match('' + opts.device, /^d[0-9]{1,3}$/))
		push(out, 'device must be the id of a device of the account, as its list names it');
	return out;
}

return {
	...base,
	id: 'devices',
	name: 'Fake VPN (a device of each instance\'s own)',
	capabilities: {
		...base.capabilities,
		device_limit: null,
		exclusive_devices: true,
		options: [ ...base.capabilities.options,
			{ name: 'device', scope: 'instance', type: 'string', default: '', pattern: /^d[0-9]{1,3}$/ } ]
	},
	register_key, unregister_key, validate_options
};
