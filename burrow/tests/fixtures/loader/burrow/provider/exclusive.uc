// SPDX-License-Identifier: MIT
// A test provider whose devices are exclusive (capabilities.exclusive_devices),
// on top of the offline local provider. Each instance chooses one device of
// the account by its option `device` (D1, D2, ...), and its registration is
// that device's: id 'D<n>', address 10.70.<n>.2/32 and resolver 10.70.<n>.1,
// the same for every instance that chooses it. A renewal keeps the device it
// renews, and giving a registration up leaves the device on the account.
//
// What a test steers, in the account's own store (ctx.secrets, so a second
// process sees it too):
//   renew_id   a renewal answers this device instead (a faulty provider)
//   pause      'register' or 'remove': register_key (a first registration)
//              or remove_device records in_register (in_remove) and goes on
//              once `go` is set
//   calls      every call, in order: register <instance> <id>, renew
//              <instance> <id>, unregister <instance> <id>, remove <id>
// peer() gives each device a preshared key of its own, chosen by the
// instance's own entry in ctx.account_registrations().

'use strict';

const local = require('burrow.provider.local');
const LIFETIME = 30 * 86400;

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function note(ctx, line) {
	ctx.lock('calls', 10, function() {
		let c = ctx.secrets.get('calls') || [];
		push(c, line);
		ctx.secrets.set('calls', c);
	});
}

function pause(ctx, what) {
	if (ctx.secrets.get('pause') != what)
		return;
	ctx.secrets.set('in_' + what, ctx.instance || what);
	for (let i = 0; i < 600 && ctx.secrets.get('go') == null; i++)
		sleep(50);
}

// The preshared key of device `id`: 32 bytes of its own.
function psk(id) {
	return b64enc(substr(id + ' preshared key of this device....', 0, 32));
}

function register_key(ctx, key, prev) {
	if (ctx.instance == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	if (type(key) != 'object' || type(key.public_key) != 'string')
		return fail('invalid_input', 'the core makes the key; its public half is required');
	let id = prev ? prev.id : ctx.options.device;
	let forced = prev ? ctx.secrets.get('renew_id') : null;
	if (forced != null)
		id = forced;
	let m = match('' + id, /^D([0-9]{1,3})$/);
	if (!m)
		return fail('invalid_input', 'no such device: ' + id);
	if (!prev)
		pause(ctx, 'register');
	note(ctx, (prev ? 'renew ' : 'register ') + ctx.instance + ' ' + id);
	let n = int(m[1]);
	return { ok: true, registration: {
		public_key: key.public_key,
		addresses: [ sprintf('10.70.%d.2/32', n) ],
		dns: { v4: [ sprintf('10.70.%d.1', n) ] },
		id: id,
		name: 'device ' + id,
		expires_at: ctx.now() + LIFETIME
	} };
}

function unregister_key(ctx, registration) {
	note(ctx, 'unregister ' + ctx.instance + ' ' + ((type(registration) == 'object') ? registration.id : '-'));
	return { ok: true, retained: true, message: 'the device stays on the account' };
}

function list_devices(ctx) {
	return { ok: true, devices: [ { id: 'D1', name: 'device D1' }, { id: 'D2', name: 'device D2' },
		{ id: 'D3', name: 'device D3' } ] };
}

function remove_device(ctx, id) {
	pause(ctx, 'remove');
	note(ctx, 'remove ' + id);
	return { ok: true };
}

function peer(ctx, server, hop_mode, entry) {
	let r = local.peer(ctx, server, hop_mode, entry);
	// A core older than ctx.account_registrations(): no preshared key.
	if (!r.ok || type(ctx.account_registrations) != 'function')
		return r;
	let regs = ctx.account_registrations();
	if (regs == null)
		return fail('provider', 'the registrations of the account cannot be read');
	let own = filter(regs, (e) => e.instance == ctx.instance);
	if (!length(own) || own[0].id == null)
		return fail('invalid_input', 'this instance holds no registration');
	r.peer.preshared_key = psk(own[0].id);
	return r;
}

return {
	...local,
	id: 'exclusive',
	name: 'Exclusive-device test provider',
	capabilities: { ...local.capabilities, exclusive_devices: true,
		options: [ { name: 'device', scope: 'instance', type: 'string', default: 'D1', pattern: /^D[0-9]{1,3}$/ } ] },
	register_key, unregister_key, list_devices, remove_device, peer, psk
};
