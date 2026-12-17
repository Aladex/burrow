#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The provider's declared surface: capabilities, instance options and the
// compatibility refusal for a core without the registration reader.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const MODULE = HERE + '/../files/usr/share/ucode/burrow/provider/airvpn.uc';
const C = require('burrow.contract');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}

let A = null, load_error = null;
try {
	A = loadfile(MODULE)();
} catch (e) {
	load_error = e;
}
ok('the module loads', A != null, load_error);
eq('the module is a valid provider', C.validate_provider(A), []);
ok('its identity is stable', A != null && A.contract_version == 2 && A.id == 'airvpn' && A.name == 'AirVPN',
	A ? { contract_version: A.contract_version, id: A.id, name: A.name } : null);

let c = (A != null && type(A.capabilities) == 'object') ? A.capabilities : {};
eq('the capabilities are exactly the declared WireGuard surface', c, {
	login: 'token',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ],
	ipv6: 'all',
	dns: [
		{ id: 'standard', from_registration: true },
		{ id: 'fixed', v4: [ '10.4.0.1' ], v6: [ 'fde6:7a:7d20:4::1' ] }
	],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	features: [],
	mtu: 1320,
	exclusive_devices: true,
	options: [
		{ name: 'device', scope: 'instance', type: 'string', pattern: /^[A-Za-z0-9_-]{1,64}$/, default: '' },
		{ name: 'device_made', scope: 'instance', type: 'string', pattern: /^[A-Za-z0-9_-]{1,64}$/, default: '' },
		{ name: 'entry', scope: 'instance', type: 'enum', values: [ '1', '3' ], default: '1' },
		{ name: 'port', scope: 'instance', type: 'enum', values: [ '1637', '47107', '51820' ], default: '1637' }
	]
});
eq('the capability declarations pass the contract validator', C.validate_capabilities(c), []);

let options = {};
for (let o in (c.options || []))
	options[o.name] = o;
eq('the option defaults', {
	device: options.device ? options.device.default : null,
	device_made: options.device_made ? options.device_made.default : null,
	entry: options.entry ? options.entry.default : null,
	port: options.port ? options.port.default : null
}, { device: '', device_made: '', entry: '1', port: '1637' });

for (let name in [ 'device', 'device_made' ]) {
	let p = options[name] ? options[name].pattern : null;
	ok(name + ' accepts ordinary device ids', p != null && match('D1', p) != null &&
		match('burrow-a1b2c3', p) != null && match('_-', p) != null && match(sprintf('%064d', 0), p) != null, p);
	ok(name + ' rejects empty, overlong and punctuated ids', p != null && match('', p) == null &&
		match(sprintf('%065d', 0), p) == null && match('device.one', p) == null &&
		match('device/one', p) == null && match('device one', p) == null && match('dévice', p) == null, p);
}

for (let entry in [ '1', '3' ])
	for (let port in [ '1637', '47107', '51820' ]) {
		let problems = null, thrown = null;
		try {
			problems = (A != null && type(A.validate_options) == 'function') ?
				A.validate_options({ device: '', device_made: '', entry: entry, port: port }) : null;
		} catch (e) {
			thrown = e;
		}
		let valid = entry != '1' || port != '51820';
		ok(sprintf('entry %s with port %s is %s', entry, port, valid ? 'accepted' : 'refused'),
			thrown == null && type(problems) == 'array' && (valid ? length(problems) == 0 :
			(length(problems) == 1 && index(problems[0], 'port') == 0 && index(problems[0], '51820') >= 0)),
			thrown || problems);
	}
{
	let problems = null;
	try {
		problems = (A != null && type(A.validate_options) == 'function') ? A.validate_options({}) : null;
	} catch (e) {
		problems = e;
	}
	eq('an incomplete option set has no cross-option problem', problems, []);
}

let rpc_access = (A != null && type(A.rpc) == 'object') ?
	map(sort(keys(A.rpc)), function(name) { return [ name, A.rpc[name].access ]; }) : null;
eq('the provider rpc access table is exact', rpc_access, [
	[ 'create_device', 'write' ],
	[ 'devices_detail', 'read' ],
	[ 'rename_device', 'write' ],
	[ 'restore_device', 'write' ]
]);

// A module copied beside a core without account_registrations must stop before
// it can ask the service to bind or change a device.
let guarded = [ 'register_key', 'remove_device', 'devices_detail', 'create_device', 'rename_device', 'restore_device' ];
for (let name in guarded) {
	let requests = 0;
	let ctx = {
		instance: (name == 'register_key') ? 'main' : null,
		options: { device: 'D1', device_made: '', entry: '1', port: '1637' },
		http: function(req) {
			requests++;
			return { status: 0, headers: {}, body: '', json: null, error: 'offline' };
		}
	};
	let r = null, thrown = null;
	try {
		if (name == 'register_key')
			r = A.register_key(ctx, null, null);
		else if (name == 'remove_device')
			r = A.remove_device(ctx, 'D1');
		else
			r = A.rpc[name].call(ctx, (name == 'rename_device') ? { id: 'D1', name: 'renamed' } : { id: 'D1' });
	} catch (e) {
		thrown = e;
	}
	ok(name + ' refuses a core without account_registrations before any request', thrown == null &&
		r != null && r.ok === false && r.error.code == 'unsupported' &&
		index(r.error.message, 'needs burrow core >= 0.4.0') >= 0 && requests == 0,
		{ thrown: thrown, result: r, requests: requests });
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN TESTS PASSED');
exit(fails ? 1 : 0);
