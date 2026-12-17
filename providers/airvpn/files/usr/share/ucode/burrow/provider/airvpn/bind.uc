// SPDX-License-Identifier: MIT
// Binding an instance to one device of the account. The registration is the
// device the user chose, proven to be that device's configuration; nothing
// is created or deleted on the account. The device's preshared key is kept
// per device id in the instance's own store, and the peer is built offline
// from the registration the core has committed.

'use strict';

const C = require('burrow.contract');
const API = require('burrow.provider.airvpn.api');
const ACCOUNT = require('burrow.provider.airvpn.account');
const SERVERS = require('burrow.provider.airvpn.servers');
const CONF = require('burrow.provider.airvpn.conf');
const GENERATOR = require('burrow.provider.airvpn.generator');
const VERIFY = require('burrow.provider.airvpn.verify');
const SHAPES = require('burrow.provider.airvpn.shapes');

const KEEPALIVE = 15;
const RENEW_EVERY = 7 * 86400;
// After a renewal which did not end committed the next one waits this long,
// doubling up to the cap, so that the daemon's retries cost no request.
const RENEW_WAIT_FIRST = 300;
const RENEW_WAIT_MAX = 6 * 3600;
// A device being removed from the account carries this prefix in its name.
const REMOVING = SHAPES.REMOVING;
const DEVICE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
// Which endpoint of a server each entry choice uses.
const ENTRIES = { '1': 0, '3': 1 };
// The preshared keys of the devices an instance held, by the device's full
// id, in one field: a store field name may be 64 characters, as an id may,
// so a name made of a prefix and an id would not always fit.
const KEYS = 'psks';
// The renewal backoff of the instance: { wait, after, handed }.
const BACKOFF = 'renewal';

function fail(code, message, retry_after) {
	return API.fail(code, message, retry_after);
}

// The transport's refusal with its class and retry hint kept, in a text of
// burrow's own: what the service said is never repeated. An answer without
// an error envelope (not found) is a refusal too.
function quiet(r, what) {
	if (type(r) != 'object' || type(r.error) != 'object')
		return fail('provider', 'the ' + what + ' did not answer as expected');
	let code = (type(r.error.code) == 'string') ? r.error.code : 'provider';
	let texts = {
		network: 'the ' + what + ' could not be reached',
		rate_limited: 'the service is rate limiting requests; wait before trying again',
		session_expired: 'the session is no longer valid; sign in again',
		busy: 'the session changed while the ' + what + ' was read; try again',
		invalid_input: 'the ' + what + ' request is not valid',
		provider: 'the ' + what + ' could not be read'
	};
	let e = { code: code, message: (code in texts) ? texts[code] : texts.provider };
	if (type(r.error.retry_after) == 'int' && r.error.retry_after > 0)
		e.retry_after = r.error.retry_after;
	return { ok: false, error: e };
}

// The backoff as the instance's store keeps it. Nothing is waited until a
// renewal ends without being committed: its refusal doubles the wait, and
// an answer arms it too, because the core still has to record that answer
// and give the interface its key. Only when the core hands the answered
// registration back is it known to be committed, and the backoff ends.
// What the store says is bounded before it is used: a wait is a positive
// whole number of seconds up to the cap, a deadline lies at most the cap
// ahead, and anything else counts as none.
function backoff_of(ctx) {
	let s = ctx.instance_secrets.get(BACKOFF), now = ctx.now();
	let wait = null, after = null, handed = null;
	if (type(s) == 'object') {
		if (type(s.wait) == 'int' && s.wait > 0)
			wait = (s.wait > RENEW_WAIT_MAX) ? RENEW_WAIT_MAX : s.wait;
		if (type(s.after) == 'int')
			after = (s.after > now + RENEW_WAIT_MAX) ? now + RENEW_WAIT_MAX : s.after;
		if (type(s.handed) == 'object')
			handed = s.handed;
	}
	let clamped = (type(s) == 'object') && (s.wait !== wait || s.after !== after);
	return { wait: wait, after: after, handed: handed, clamped: clamped };
}

function doubled(wait) {
	let next = (wait != null) ? wait * 2 : RENEW_WAIT_FIRST;
	return (next > RENEW_WAIT_MAX) ? RENEW_WAIT_MAX : next;
}

// The guard is what makes a renewal wait: it has to be in the store before
// anything is asked of the service, or the next tick would ask again.
function keep_backoff(ctx, state) {
	return ctx.instance_secrets.set(BACKOFF, state);
}

// Whether a renewal has to wait, and the refusal saying how long. The last
// renewal was refused, or answered and not yet confirmed by the core.
function renewal_waiting(state, now, force) {
	if (force || state.after == null || now >= state.after)
		return null;
	let left = state.after - now, n, unit;
	if (left >= 2 * 3600) {
		n = int((left + 3599) / 3600);
		unit = (n == 1) ? 'hour' : 'hours';
	} else {
		n = int((left + 59) / 60);
		unit = (n == 1) ? 'minute' : 'minutes';
	}
	let why = (state.handed != null) ? 'is not confirmed yet' : 'failed';
	return fail('busy', sprintf('the last renewal of this device %s; the next try is in about %d %s', why, n, unit));
}

// What tells one registration of a device from the next one as the core
// hands it back: its renewal time, its public key and its addresses.
function fingerprint(reg) {
	let r = (type(reg) == 'object') ? reg : {};
	return sprintf('%J', [ r.refresh_at, r.public_key, r.addresses ]);
}

// The preshared keys the instance's store keeps, by device id.
function kept_keys(store) {
	let keys = store.get(KEYS);
	return (type(keys) == 'object') ? keys : {};
}

function kept_key(store, id) {
	let key = kept_keys(store)[id];
	return (type(key) == 'string') ? key : null;
}

function keep_key(store, id, key) {
	let keys = kept_keys(store);
	keys[id] = key;
	return store.set(KEYS, keys);
}

// A name the generator can be asked for: one line, not blank, not too long.
function usable_name(name) {
	return (type(name) == 'string' && API.plain(name) && length(trim(name)) > 0 && length(name) <= C.MAX_TEXT)
		? name : null;
}

// Whether another device of the account carries the same name.
function named_twice(devices, id, name) {
	for (let d in devices)
		if (type(d) == 'object' && d.id !== id && d.name === name)
			return true;
	return false;
}

// The instance which holds device `id`, or null. The instance asking is not
// held against itself: its own renewal passes.
function holder_of(regs, id, instance) {
	for (let h in regs)
		if (type(h) == 'object' && h.id === id && h.instance != instance)
			return (type(h.instance) == 'string' && length(h.instance)) ? h.instance : 'another instance';
	return null;
}

// The public server list's first server, for a registration without a pinned
// server. The name, or the transport's refusal in burrow's own words.
function first_server(ctx) {
	let s = API.get(ctx, 'status', {}, null);
	if (!s.ok)
		return quiet(s, 'server list');
	let list = SERVERS.normalize(s.json);
	s = null;
	if (list == null || !length(list.servers))
		return fail('provider', 'no server is available for the registration; refresh the server list and try again');
	return { name: list.servers[0].name };
}

function register_key(ctx, key, prev, opts) {
	if (ctx.instance == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	if (key != null)
		return fail('invalid_input', 'the service provides the key; a key made here cannot be registered');
	// A renewal is of the device the instance holds, never of the one its
	// option names now: a saved choice which was not applied changes nothing.
	let renewal = (prev != null);
	let id = renewal ? ((type(prev) == 'object') ? prev.id : null)
		: ((type(ctx.options) == 'object') ? ctx.options.device : null);
	if (type(id) != 'string' || match(id, DEVICE_ID_RE) == null)
		return renewal ? fail('invalid_input', 'the previous registration names no device this router can renew')
			: fail('invalid_input', 'choose an AirVPN device for this instance');
	let api_key = API.session(ctx);
	if (api_key == null)
		return fail('not_logged_in', 'sign in first');
	let force = (type(opts) == 'object' && opts.force === true);
	let state = null;
	if (renewal) {
		state = backoff_of(ctx);
		let handed = state.handed;
		// The core hands back the registration it recorded: that confirms
		// the renewal answered last time. Its renewal time lies a second
		// after the record's, so even two answers in one second differ.
		if (handed != null && handed.after != null && fingerprint(prev) == handed.after)
			state = { wait: null, after: null, handed: null };
		else {
			if (state.clamped) {
				// A wait or deadline out of bounds is put back within them. A
				// store which will not have that leaves no deadline at all
				// here rather than one which never passes.
				if (keep_backoff(ctx, state))
					delete state.clamped;
				else
					state.after = null;
			}
			let waiting = renewal_waiting(state, ctx.now(), force);
			if (waiting)
				return waiting;
			// The renewal answered last time was not recorded: it counts as
			// a failure, besides whatever this call ends as.
			if (handed != null) {
				state.wait = doubled(state.wait);
				state.handed = null;
			}
		}
	}
	// The wait this renewal doubles, should it fail: the one before it.
	let prior = (renewal) ? state.wait : null;
	if (renewal) {
		// Admitted: the guard is kept first, and nothing is asked if the
		// store will not have it. Until its deadline passes, this renewal
		// counts as one which was asked and not committed.
		state.wait = (state.wait != null) ? state.wait : RENEW_WAIT_FIRST;
		state.after = ctx.now() + state.wait;
		state.handed = null;
		if (!keep_backoff(ctx, state))
			return fail('provider', 'the renewal guard could not be kept; nothing was asked of the service');
	}
	// From here on a renewal's failure postpones the next one.
	let done = function(r) {
		if (renewal && r != null && r.ok !== true) {
			state.wait = doubled(prior);
			state.after = ctx.now() + state.wait;
			// The guard kept above holds until its deadline even if this
			// write fails: the next try then comes one window early.
			keep_backoff(ctx, state);
		}
		return r;
	};

	let regs = ctx.account_registrations();
	if (type(regs) != 'array')
		return done(fail('provider', 'the registration store cannot be read'));
	let holder = holder_of(regs, id, ctx.instance);
	if (holder != null) {
		// The device's name is known without a request only on a renewal.
		let known = (renewal && usable_name(prev.name) != null) ? prev.name : id;
		return done(fail('invalid_input', sprintf('device %s is used by instance %s; choose another', known, holder)));
	}

	let r = ACCOUNT.devices(ctx);
	if (!r.ok)
		return done(quiet(r, 'device list'));
	let devices = API.device_list(r);
	if (devices == null)
		return done(fail('provider', 'the service sent no device list'));
	let device = null;
	for (let d in devices)
		if (type(d) == 'object' && d.id === id)
			device = d;
	r = null;
	if (device == null || device.status == SHAPES.STATUSES.deleted)
		return done(fail('invalid_input', 'the chosen AirVPN device no longer exists; choose another'));
	let name = usable_name(device.name);
	if (name != null && substr(name, 0, length(REMOVING)) == REMOVING)
		return done(fail('invalid_input',
			'this device is being removed from your AirVPN account; choose another or Restore it'));
	if (device.status != SHAPES.STATUSES.ready)
		return done(fail('busy', 'AirVPN is still creating this device; apply again shortly'));
	if (name == null || named_twice(devices, id, name))
		return done(fail('invalid_input', 'rename it in the Client Area first'));

	let pinned = (type(ctx.settings) == 'object') ? usable_name(ctx.settings.fixed_server) : null;
	let server = (pinned != null) ? { name: pinned } : first_server(ctx);
	if (server.name == null)
		return done(server);

	// The generator's refusals already come in a text of burrow's own.
	let g = GENERATOR.fetch(ctx, api_key, name, server.name);
	if (!g.ok)
		return done((type(g.error) == 'object') ? g
			: fail('provider', 'the generator does not know this device or server; choose another'));
	let conf = CONF.parse(g.text);
	g = null;
	if (!conf.ok)
		return done(fail('provider', 'the generator returned a configuration this router cannot use: ' + conf.error.message));
	let proof = VERIFY.verify(ctx, device, conf);
	if (proof.ok !== true) {
		if (proof.error == 'other_device')
			return done(fail('busy', 'AirVPN sent another device\'s configuration; try again shortly'));
		return done(proof);
	}

	// The preshared key is the device's. A first registration keeps it by
	// the device's id; a renewal must find the same one there and never
	// writes: a device whose key changed is set up again, not renewed.
	let store = ctx.instance_secrets;
	if (renewal) {
		let kept = kept_key(store, id);
		if (kept == null)
			return done(fail('provider',
				'the stored preshared key of this device is missing; use Change device to set it up again'));
		if (kept !== conf.preshared_key)
			return done(fail('provider',
				'AirVPN changed this device\'s preshared key; use Change device to set it up again'));
	}

	let registration = {
		private_key: conf.private_key,
		public_key: device.wireguard_public_key,
		addresses: conf.addresses,
		dns: conf.dns,
		id: id,
		name: name,
		// A second after the record's time when both fall in one second, so
		// that the core's record always tells this answer from the last one.
		refresh_at: max(ctx.now() + RENEW_EVERY,
			(renewal && type(prev.refresh_at) == 'int') ? prev.refresh_at + 1 : 0)
	};
	if (!renewal && !keep_key(store, id, conf.preshared_key))
		return fail('provider', 'the device\'s preshared key could not be stored; nothing was registered');
	if (renewal) {
		// Answered, and not finished until the core records it. Should this
		// write fail, the guard kept before the request still holds: the
		// renewal then counts as refused, and the wait doubles once more,
		// even when the core goes on to record it: a manual renewal waits out
		// the guard, while the weekly one is due long after it.
		state.handed = { after: fingerprint(registration) };
		keep_backoff(ctx, state);
	} else if (store.get(BACKOFF) != null) {
		// A first registration starts over.
		store.delete(BACKOFF);
	}
	return { ok: true, registration: registration };
}

// Nothing is deleted: the devices of the account are the user's. Said so,
// with the device's name, for the core to log and to show.
function unregister_key(ctx, registration) {
	let id = (type(registration) == 'object' && type(registration.id) == 'string' && length(registration.id))
		? registration.id : null;
	if (id == null)
		return { ok: true };
	let name = (type(registration) == 'object') ? usable_name(registration.name) : null;
	return { ok: true, retained: true, message: sprintf(
		'The device %s stays on your AirVPN account; remove it in the Client Area or with Remove below ' +
		'if you no longer need it.',
		(name != null) ? name : substr(id, 0, C.MAX_TEXT)) };
}

// The device the core has committed to this instance: the first entry its
// registrations list names for it (an earlier one a repair may give back
// follows), or null.
function committed_device(ctx, regs) {
	for (let h in regs)
		if (type(h) == 'object' && h.instance == ctx.instance)
			return (type(h.id) == 'string' && length(h.id)) ? h.id : null;
	return null;
}

function peer(ctx, server, hop_mode, entry) {
	if (ctx.instance == null)
		return fail('invalid_input', 'peer() needs an instance context');
	if (hop_mode != 'standard')
		return fail('invalid_input', 'this provider offers the standard hop mode only');
	if (entry != null)
		return fail('invalid_input', 'the standard mode takes no entry server');
	if (type(server) != 'object' || type(server.hop_modes) != 'array' || index(server.hop_modes, 'standard') < 0)
		return fail('invalid_input', 'this server does not carry the standard hop mode');
	let options = (type(ctx.options) == 'object') ? ctx.options : {};
	let which = ENTRIES[options.entry];
	if (which == null)
		return fail('invalid_input', 'the entry must be 1 or 3');
	let port = '' + options.port;
	if (!match(port, /^[0-9]{1,5}$/) || int(port) < 1 || int(port) > 65535)
		return fail('invalid_input', 'the port must be a port number');
	port = int(port);
	if (which == 0 && port == 51820)
		return fail('invalid_input', 'port 51820 is available on entry 3 only');
	let ep = (type(server.endpoints) == 'array') ? server.endpoints[which] : null;
	if (type(ep) != 'object' || !C.is_ip(ep.host) || index(ep.host, ':') >= 0 || !C.is_wg_key(ep.public_key))
		return fail('invalid_input', 'the server record has no usable entry ' + ((which == 0) ? '1' : '3'));

	// The preshared key is the committed registration's: one kept for a
	// device the option names but the instance does not hold builds nothing.
	let regs = ctx.account_registrations();
	if (type(regs) != 'array')
		return fail('provider', 'the registration store cannot be read');
	let id = committed_device(ctx, regs);
	if (id == null)
		return fail('invalid_input', 'this instance holds no registered device; apply first');
	let psk = kept_key(ctx.instance_secrets, id);
	if (!C.is_wg_key(psk))
		return fail('invalid_input',
			'the preshared key of the registered device is not stored; clear the credentials and apply again');
	return { ok: true, peer: {
		endpoint_host: ep.host,
		endpoint_port: port,
		public_key: ep.public_key,
		allowed_ips: [ '0.0.0.0/0', '::/0' ],
		preshared_key: psk,
		persistent_keepalive: KEEPALIVE
	} };
}

return { register_key, unregister_key, peer, quiet, usable_name, REMOVING, DEVICE_ID_RE,
	RENEW_WAIT_FIRST, RENEW_WAIT_MAX, KEEPALIVE };
