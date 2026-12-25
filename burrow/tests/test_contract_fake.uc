#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The contract suite against the fake provider. The fake is deliberately
// small but complete (tests/fixtures/fake_provider.uc), so this file is what
// proves the suite bites: when the fake breaks a rule, a check here fails.
// Real providers run the same suite from their own test files. The fakes
// with a peer bound to a registration and with a device per instance
// (fake_provider_regpeer.uc, fake_provider_devices.uc, fake_provider_bound.uc)
// stand on the paths the suite takes only when the fixture says so, and
// fake_provider_transport.uc on the one taken for a provider with transports.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
// The fake provider requires its helper modules by name, as a real one does.
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
const suite = loadfile(HERE + '/contract/suite.uc')();
const fixture = loadfile(HERE + '/fixtures/fake_fixture.uc')();

// By path, so the suite also watches what loading the module does.
let res = suite.run(HERE + '/fixtures/fake_provider.uc', fixture);
let fails = res.fails;

// The same fake, with two servers of one city in different places: the one
// rule it breaks is one the suite holds, so the run fails on that check alone.
import { readfile } from 'fs';
let moved = json(readfile(HERE + '/fixtures/fake_servers.json')).servers;
moved[2].lat += 1;
global.FAKE_SERVERS = moved;
let apart = suite.run(HERE + '/fixtures/fake_provider.uc', loadfile(HERE + '/fixtures/fake_fixture.uc')(),
	{ quiet: true });
delete global.FAKE_SERVERS;
if (sprintf('%J', apart.failed) != sprintf('%J', [ 'the servers of one city give one position' ])) {
	printf('FAIL the suite holds the servers of one city to one position (failed: %J)\n', apart.failed);
	fails++;
} else {
	printf('ok   the suite holds the servers of one city to one position\n');
}

// ── what the suite does only when the fixture says so ────────────────────
//
// Three more fakes, each needing one of the suite's opt-in paths. Each
// passes with the fixture saying so, and fails on named checks, and only
// those, without: that is what shows the path is the suite's and the checks
// bite.

function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
		return;
	}
	fails++;
	printf('FAIL %s\n', label);
	if (detail != null)
		printf('       - %s\n', sprintf('%J', detail));
}
// The run failed on exactly these checks, in this order, and no other.
function failed_alone(label, res, want) {
	check(label, sprintf('%J', res.failed) == sprintf('%J', want), res.failed);
}

// A peer bound to the instance's registration (fake_provider_regpeer.uc):
// refused until the instance holds a device.
{
	const path = HERE + '/fixtures/fake_provider_regpeer.uc';
	let flagged = { ...fixture, peer_needs_registration: true };
	let r = suite.run(path, flagged);
	check('a provider whose peer needs the registration passes once the suite registers first', r.fails == 0, r.failed);
	let plain = suite.run(path, fixture, { quiet: true });
	failed_alone('without the fixture saying so, its peer is refused on every hop mode, and only there', plain, [
		'peer() accepts hop mode "standard" on a server that carries it',
		'peer() accepts hop mode "double" on a server that carries it',
		'peer() accepts hop mode "multi" on a server that carries it' ]);
	// Every peer() call of the section is offline, the refusals included:
	// one row per call that reached the network.
	const no_request = function(what) { return 'peer() ' + what + ' makes no network request'; };
	const all_rows = [
		no_request('before any registration'),
		no_request('refusing an entry server for hop mode "standard"'),
		no_request('for "standard"'),
		no_request('refusing an entry server for hop mode "double"'),
		no_request('for "double"'),
		no_request('refusing hop mode "multi" without an entry server'),
		no_request('for "multi"'),
		no_request('refusing a hop mode the server does not carry'),
		no_request('refusing an undeclared hop mode') ];
	global.FAKE_PEER_ONLINE = true;
	let online = suite.run(path, flagged, { quiet: true });
	failed_alone('a peer that makes a request on every call fails one no-request check per call, and only those', online, all_rows);
	// ... and a request on one refusal path only, whichever: each refusal is
	// offline on its own.
	for (let when in [
		[ 'undeclared', [ no_request('refusing an undeclared hop mode') ] ],
		[ 'uncarried', [ no_request('refusing a hop mode the server does not carry') ] ],
		[ 'no-entry', [ no_request('refusing hop mode "multi" without an entry server') ] ],
		[ 'has-entry', [ no_request('refusing an entry server for hop mode "standard"'),
			no_request('refusing an entry server for hop mode "double"') ] ] ]) {
		global.FAKE_PEER_ONLINE = when[0];
		let one = suite.run(path, flagged, { quiet: true });
		failed_alone(sprintf('a peer that makes a request only when refusing (%s) fails that check, and only it', when[0]), one, when[1]);
	}
	delete global.FAKE_PEER_ONLINE;
	global.FAKE_PEER_PREREFUSAL = 'provider';
	let coded = suite.run(path, flagged, { quiet: true });
	delete global.FAKE_PEER_PREREFUSAL;
	failed_alone('a peer refused before any registration with another code fails that check, and only it', coded,
		[ 'peer() before any registration is refused with invalid_input' ]);
}

// A provider with a transport beside plain UDP (fake_provider_transport.uc):
// asked for the same peers over it, and each rule it breaks is named.
{
	const path = HERE + '/fixtures/fake_provider_transport.uc';
	let r = suite.run(path, fixture);
	check('a provider with a transport passes', r.fails == 0, r.failed);
	const each_mode = (what) => map([ 'standard', 'double', 'multi' ], (m) => sprintf(what, m));
	const other_peer = (modes) => map(modes, (m) => sprintf((m == 'multi')
		? 'peer() for "%s" over "wrapped" uses the key and hop port of one exit endpoint'
		: 'peer() for "%s" over "wrapped" is host, port and key of one endpoint the server lists', m));
	for (let when in [
		[ 'unasked', each_mode('peer() for "%s" is a valid peer') ],
		[ 'missing', each_mode('peer() for "%s" over "wrapped" is a valid peer with its relay') ],
		[ 'name', each_mode('peer() for "%s" over "wrapped" is a valid peer with its relay') ],
		[ 'online', each_mode('peer() for "%s" over "wrapped" makes no network request') ],
		[ 'undeclared', [ 'peer() refuses an undeclared transport with invalid_input' ] ],
		// The rule of the plain call, in the form of the mode's entry.
		[ 'other-key', other_peer([ 'standard', 'double', 'multi' ]) ],
		[ 'other-host', [ ...other_peer([ 'standard', 'double' ]),
			'peer() for "multi" over "wrapped" enters at an address the entry server lists' ] ],
		[ 'other-port', other_peer([ 'standard', 'double', 'multi' ]) ] ]) {
		global.FAKE_TRANSPORT_BREAKS = when[0];
		let one = suite.run(path, fixture, { quiet: true });
		failed_alone(sprintf('a transport broken one way (%s) fails its own checks, and only those', when[0]), one, when[1]);
	}
	delete global.FAKE_TRANSPORT_BREAKS;
	// One that carries only a hop mode: asked for that, and held to refuse the
	// others.
	global.FAKE_TRANSPORT_MODES = [ 'standard' ];
	let some = suite.run(path, fixture, { quiet: true });
	failed_alone('a transport for one hop mode passes', some, []);
	for (let how in [ 'uncarried', 'uncarried-code' ]) {
		global.FAKE_TRANSPORT_BREAKS = how;
		failed_alone(sprintf('and has to refuse the others as such (%s)', how), suite.run(path, fixture, { quiet: true }),
			map([ 'double', 'multi' ], (m) => sprintf('peer() refuses "%s" over "wrapped", which does not carry it', m)));
	}
	delete global.FAKE_TRANSPORT_BREAKS;
	delete global.FAKE_TRANSPORT_MODES;
}

// A service whose devices are the user's to pick: three of them on the
// account from the start, and a device for each instance.
const API = loadfile(HERE + '/fixtures/fake_api.uc')();
const device_world = function(env) {
	let devices = {};
	for (let id in [ 'd1', 'd2', 'd3' ])
		devices[id] = { id: id, name: 'device ' + id, pubkey: 'unset', created: env.now() - 3600 };
	return API.make(env, { devices: devices });
};
const device_fixture = function(options, extra) {
	return { ...fixture, options: options, world: device_world, ...(extra || {}) };
};
// A device for each instance: main d1 and second d2; the third instance,
// which the suite registers once main is unregistered, takes the device
// main released, d1 (the same device reused).
const each = function(instance) {
	return { device: (instance == 'second') ? 'd2' : 'd1' };
};

// Instances that each need a device of their own (fake_provider_devices.uc):
// the second instance can register only with options of its own.
{
	const path = HERE + '/fixtures/fake_provider_devices.uc';
	let r = suite.run(path, device_fixture(each));
	check('a provider whose instances need different options passes with options per instance', r.fails == 0, r.failed);
	let one = suite.run(path, device_fixture({ device: 'd1' }), { quiet: true });
	failed_alone('with one options object for every instance, the second cannot register its device, and only that fails', one,
		[ 'a second instance registers its own key' ]);
	// Options a router would refuse for the second instance: said by
	// validate_options(), and by the registration that gets them.
	let refused = suite.run(path, device_fixture(function(instance) {
		return { device: (instance == 'second') ? 'no such device' : 'd1' };
	}), { quiet: true });
	failed_alone('options of one instance that the provider refuses fail its own validate_options() check, and the registration', refused,
		[ 'validate_options() accepts the options of instance "second"', 'a second instance registers its own key' ]);
}

// The same service with its peer bound to the device (fake_provider_bound.uc):
// the peer section's registration needs a device, which the fixture picks.
{
	const path = HERE + '/fixtures/fake_provider_bound.uc';
	let hooked = device_fixture(each, { peer_needs_registration: true,
		registration_options: function(defaults) { return { ...defaults, device: 'd1' }; } });
	let r = suite.run(path, hooked);
	check('a provider whose peer needs a registered device passes with the fixture picking it for that registration',
		r.fails == 0, r.failed);
	let unhooked = suite.run(path, device_fixture(each, { peer_needs_registration: true }), { quiet: true });
	failed_alone('without a device for that registration it is refused, and the peer after it, and only those', unhooked, [
		'register_key() succeeds before the peer is asked for',
		'peer() accepts hop mode "standard" on a server that carries it',
		'peer() accepts hop mode "double" on a server that carries it',
		'peer() accepts hop mode "multi" on a server that carries it' ]);
}


// ── answers the core does not take as they come ──────────────────────────
//
// The device fake has a switch for each of three answers the core treats
// its own way: a renewal of another device (refused for a provider of
// exclusive devices), a success that carries an error as well (not a result
// the core reads), and an unregister_key() that fails (logged, and the
// device forgotten all the same). With a switch set the suite does what the
// core does, on named checks.

const devices_path = HERE + '/fixtures/fake_provider_devices.uc';
{
	global.FAKE_RENEWAL_DEVICE = 'd3';
	let other = suite.run(devices_path, device_fixture(each), { quiet: true });
	delete global.FAKE_RENEWAL_DEVICE;
	failed_alone('a renewal that answers another device fails the provider, and only there', other, [
		'register_key() of "main" keeps the device the instance holds (exclusive devices)',
		'register_key() with the previous registration succeeds (renewal)',
		'register_key() of "second" keeps the device the instance holds (exclusive devices)',
		'the other instance\'s registration still renews' ]);
}
{
	global.FAKE_RENEWAL_ERROR = true;
	let odd = suite.run(devices_path, device_fixture(each), { quiet: true });
	delete global.FAKE_RENEWAL_ERROR;
	failed_alone('a renewal whose answer is not a valid result fails the provider, and only there', odd, [
		'register_key() of "main" returns a valid result',
		'register_key() with the previous registration succeeds (renewal)',
		'register_key() of "second" returns a valid result',
		'the other instance\'s registration still renews' ]);
}
{
	global.FAKE_UNREGISTER_FAILS = true;
	let dead = suite.run(devices_path, device_fixture(each), { quiet: true });
	delete global.FAKE_UNREGISTER_FAILS;
	failed_alone('an unregister_key() that fails is reported, and the device is released all the same', dead, [
		'unregister_key() succeeds',
		'unregistering a key that is already gone is not an error' ]);
}

// A third instance after the first unregistered: which device it gets is
// the provider's to say. The device fake's devices are the user's, so third
// may take another of them; a provider that makes a device per registration
// (the base fake declaring exclusive devices) answers a new one, since it
// deleted main's. Neither may be held to the device main held.
{
	const own = function(instance) {
		return { device: (instance == 'second') ? 'd2' : ((instance == 'third') ? 'd3' : 'd1') };
	};
	let other = suite.run(devices_path, device_fixture(own), { quiet: true });
	check('a third instance may take a device of its own after the first instance unregistered', other.fails == 0, other.failed);
	let made = suite.run(HERE + '/fixtures/fake_provider_exclusive.uc', fixture, { quiet: true });
	check('a provider of exclusive devices that makes a device per registration, and deletes it on unregister, passes',
		made.fails == 0, made.failed);
}

// The reference's own rule: a renewal is of the device the instance holds,
// whatever the option says by then; a device another instance holds is
// refused to this one.
{
	const CTXD = loadfile(HERE + '/contract/ctx.uc')();
	const fake = loadfile(devices_path)();
	let picked = 'd1';
	let w = null;
	let b = CTXD.make({
		provider: fake.id, capabilities: fake.capabilities, settings: function() { return {}; },
		options: function() { return { device: picked }; },
		respond: function(req) { return w.respond(req); }
	});
	w = device_world({ now: function() { return b.journal.now; } });
	check('the reference signs in', fake.login(b.account(), { token: API.GOOD_TOKEN }).ok === true);
	let pub = { public_key: fixture.keys[0].public_key };
	let first = fake.register_key(b.instance('main'), pub, null);
	b.registered('main', first);
	picked = 'd3';
	let again = fake.register_key(b.instance('main'), pub, first.registration);
	check('the reference renews the device the instance holds, whatever the option says by then',
		first.ok === true && first.registration.id == 'd1' && again.ok === true && again.registration.id == 'd1',
		sprintf('%J / %J', first, again));
	picked = 'd1';
	let second = fake.register_key(b.instance('second'), { public_key: fixture.keys[1].public_key }, null);
	check('and refuses another instance the device the first one holds',
		second.ok === false && second.error.code == 'invalid_input' && index(second.error.message, 'instance main') >= 0,
		second);
	// Once the first instance's registration is forgotten, the device is
	// free: the same device, reused by another instance.
	b.forgotten('main');
	let third = fake.register_key(b.instance('third'), { public_key: fixture.keys[2].public_key }, null);
	check('and lets another instance take the device once the first registration is forgotten',
		third.ok === true && third.registration.id == 'd1', third);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CONTRACT TESTS PASSED');
exit(fails ? 1 : 0);
