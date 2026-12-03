// SPDX-License-Identifier: MIT
// No instance name is special. Every instance is a `config instance` section
// the user created; none is shipped, none is the default of a program or an
// rpc method, and the shared options live in `config globals` alone. These
// tests pin that down at every layer that used to fall back to a fixed name:
// the settings loader, the operations in burrow.apply and burrow.rotate, the
// rpc object and the command-line programs.

'use strict';

global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';
import { readfile, writefile, stat, unlink, mkdir } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const _common = require('burrow.common');
const _apply = require('burrow.apply');
const _rotate = require('burrow.rotate');
const _underlay = require('burrow.underlay');

const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const STATE = getenv('BURROW_STATE_DIR') || '/tmp';
const BIN = HERE + '/../files/usr/bin';

let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }
function eq(l, g, w) {
	let gs = sprintf('%J', g), ws = sprintf('%J', w);
	ok(l, gs == ws);
	if (gs != ws)
		printf('       got:  %s\n       want: %s\n', gs, ws);
}

function config(burrow) {
	global.MOCK_UCI = { burrow: burrow, network: {}, firewall: {}, dhcp: {} };
	return cursor();
}

// ── the order of instances is their names' order ─────────────────────────
{
	let uci = config({
		globals: { '.type': 'globals' },
		zeta: { '.type': 'instance' },
		main: { '.type': 'instance' },
		alpha: { '.type': 'instance' }
	});
	eq('instances are listed by name, main among them', _common.list_instances(uci),
		[ 'alpha', 'main', 'zeta' ]);
	uci = config({ globals: { '.type': 'globals' } });
	eq('a config without instances lists none', _common.list_instances(uci), []);
}

// ── settings: a name is required, the interface follows it ───────────────
{
	let uci = config({
		globals: { '.type': 'globals' },
		main: { '.type': 'instance' },
		media: { '.type': 'instance' },
		home: { '.type': 'instance', interface: 'burrow' }
	});
	eq('load_settings without a name loads nothing', _common.load_settings(uci, null), null);
	eq('nor for a name that is not valid', _common.load_settings(uci, 'a b'), null);
	eq('an instance without an interface option owns pv_<name>',
		_common.load_settings(uci, 'media').interface, 'pv_media');
	eq('main the same as any other', _common.load_settings(uci, 'main').interface, 'pv_main');
	eq('an interface option is still honoured', _common.load_settings(uci, 'home').interface, 'burrow');
	eq('instance_interface derives the default from the name',
		_common.instance_interface(null, 'media'), 'pv_media');
	eq('and falls back to it when the option is refused',
		_common.instance_interface('bad name', 'media'), 'pv_media');
}

// ── the shared options come from globals and nowhere else ────────────────
{
	let uci = config({
		globals: { '.type': 'globals', cache_dir: '/srv/burrow', cache_refresh_interval: '7200' },
		main: { '.type': 'instance', cache_dir: '/mnt/old', cache_refresh_interval: '3600' }
	});
	let sh = _common.load_shared(uci);
	eq('load_shared reads globals', [ sh.cache_dir, sh.cache_refresh_interval ], [ '/srv/burrow', 7200 ]);
	let s = _common.load_settings(uci, 'main');
	eq('an instance gets the shared options from globals, not from its own section',
		[ s.cache_dir, s.cache_refresh_interval ], [ '/srv/burrow', 7200 ]);

	uci = config({ main: { '.type': 'instance', cache_dir: '/mnt/old', cache_refresh_interval: '3600' } });
	sh = _common.load_shared(uci);
	eq('without globals the defaults apply; main is not read',
		[ sh.cache_dir, sh.cache_refresh_interval ], [ '', 21600 ]);
}

// ── operations need a name ───────────────────────────────────────────────
{
	let uci = config({
		globals: { '.type': 'globals' },
		main: { '.type': 'instance', interface: 'burrow' }
	});
	// Refused for having no name, not for anything an instance could fail
	// on: main here has no account, so acting on it would fail too.
	let gone = function(r) {
		let msg = (type(r) == 'object') ? ((type(r.error) == 'object') ? r.error.message : r.error) : null;
		return index(msg || '', 'a valid instance name is required') == 0;
	};
	ok('apply without a name is refused', gone(_apply.apply(uci, null)));
	ok('disconnect without a name is refused', gone(_apply.disconnect(uci, null)));
	ok('clear_credentials without a name is refused', gone(_apply.clear_credentials(uci, null)));
	ok('renew_registration without a name is refused', gone(_apply.renew_registration(uci, null)));
	ok('catch_up without a name is refused', gone(_apply.catch_up(uci, null)));
	ok('rotate without a name is refused', gone(_rotate.rotate(uci, null)));
	let r = _apply.run_apply(null);
	ok('run_apply without a name is refused', gone(r));
	ok('and leaves no apply record for an instance it never ran',
		!stat(_common.APPLY_STATUS_FILE) || (json(readfile(_common.APPLY_STATUS_FILE)) || {}).instance != 'main');
}

// ── rotation state and locks: one naming rule ─────────────────────────────
{
	unlink(RUN + '/burrow_rotate_state.json');
	_rotate.mark_attempt(time(), 'main');
	ok('main\'s rotation state is named after it like any other',
		stat(RUN + '/burrow/burrow_rotate_state_main.json') != null);
	ok('and nothing is written under the old unnamed path', stat(RUN + '/burrow_rotate_state.json') == null);
	_rotate.mark_attempt(time(), 'media');
	ok('another instance follows the same rule', stat(RUN + '/burrow/burrow_rotate_state_media.json') != null);
	ok('state without a name is not recorded', _rotate.record({ x: 1 }, null) == null);
	eq('the uplink record of main is named after it', _underlay.park_path('main'),
		RUN + '/burrow/burrow_uplink_main.json');
	eq('and there is none without a name', _underlay.park_path(null), null);
}

// ── main is deleted like any other instance ───────────────────────────────
{
	let uci = config({
		globals: { '.type': 'globals', config_version: '4' },
		main: { '.type': 'instance', interface: 'burrow', locations: 'de' },
		media: { '.type': 'instance', interface: 'pv_media' }
	});
	let r = _apply.delete_instance(uci, 'main');
	eq('deleting main deletes it', [ r.ok, r.deleted, r.reset ], [ true, 'main', null ]);
	uci = cursor();
	ok('the section is gone', uci.get('burrow', 'main') == null);
	ok('the others stay', uci.get('burrow', 'media') == 'instance');
	eq('the schema stamp stays in globals', uci.get('burrow', 'globals', 'config_version'), '4');
	r = _apply.delete_instance(uci, 'media');
	ok('the last one can be deleted too', r.ok == true && cursor().get('burrow', 'media') == null);
	eq('and nothing is left', _common.list_instances(cursor()), []);
}

// ── the rpc object has no default instance ───────────────────────────────
{
	config({
		globals: { '.type': 'globals' },
		main: { '.type': 'instance', interface: 'burrow', provider: 'local' }
	});
	let m = loadfile(RPCD)().burrow;
	for (let meth in [ 'status', 'external_ip', 'key_renew', 'apply', 'apply_start', 'rotate_now',
	                   'disconnect', 'clear_credentials' ]) {
		let r = m[meth].call({ args: {} });
		ok(meth + ' without an instance names what is missing',
			type(r) == 'object' && r.code == 'invalid_input' && index(r.error || '', '"instance"') >= 0);
		r = m[meth].call({ args: { instance: 'nope' } });
		ok(meth + ' with an unknown instance says so', type(r) == 'object' && r.error == 'no such instance');
	}
	let r = m.status.call({ args: { instance: 'main' } });
	ok('main is reached when it is named', type(r) == 'object' && r.error == null && r.instance == 'main');
	r = m.session_state.call({ args: {} });
	ok('an account method with nothing named does not pick main\'s account',
		type(r) == 'object' && r.code == 'invalid_input');
	r = m.session_state.call({ args: { instance: 'main' } });
	ok('but follows a named instance to its account', type(r) == 'object' && r.code != 'invalid_input');
	eq('instances lists what is configured', map(m.instances.call({}).instances, (x) => x.instance), [ 'main' ]);
	config({ globals: { '.type': 'globals' } });
	eq('and nothing on a fresh install', m.instances.call({}).instances, []);
}

// ── the command-line programs ────────────────────────────────────────────
// Run as programs against a config handed over in BURROW_MOCK_UCI. Without an
// argument they act on the only instance, and refuse when there are none or
// several, naming the ones there are.
{
	let dir = STATE + '/names';
	mkdir(dir);
	let cfg = dir + '/uci.json';
	let prog = function(name, burrow, args) {
		writefile(cfg, sprintf('%J', { burrow: burrow, network: {} }));
		let cmd = sprintf('BURROW_MOCK_UCI=%s %s %s -L %s/fixtures/loader/*.uc -S %s/%s %s 2>&1; echo "rc=$?"',
			cfg, getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', HERE, BIN, name, join(' ', args || []));
		let p = require('fs').popen(cmd, 'r');
		let out = p.read('all');
		p.close();
		let m = match(out, /rc=([0-9]+)\n?$/);
		return { rc: m ? int(m[1]) : -1, out: out };
	};
	for (let name in [ 'burrow-apply', 'burrow-rotate' ]) {
		let r = prog(name, { globals: { '.type': 'globals' } });
		ok(name + ' with no instances exits non-zero', r.rc != 0);
		ok(name + ' and says there are none', index(r.out, 'no instance') >= 0);
		r = prog(name, { globals: { '.type': 'globals' }, home: { '.type': 'instance' },
			media: { '.type': 'instance' } });
		ok(name + ' with several exits non-zero', r.rc != 0);
		ok(name + ' and lists them', index(r.out, 'home') >= 0 && index(r.out, 'media') >= 0);
		r = prog(name, { globals: { '.type': 'globals' }, home: { '.type': 'instance' } }, [ 'nope' ]);
		ok(name + ' with an unknown name exits non-zero', r.rc != 0 && index(r.out, 'home') >= 0);
	}
	unlink(_common.APPLY_STATUS_FILE);
	let r = prog('burrow-apply', { globals: { '.type': 'globals' }, home: { '.type': 'instance' } });
	let st = json(readfile(_common.APPLY_STATUS_FILE) || 'null');
	ok('burrow-apply with one instance applies that one', type(st) == 'object' && st.instance == 'home');
	r = prog('burrow-rotate', { globals: { '.type': 'globals' }, home: { '.type': 'instance' } });
	ok('burrow-rotate with one instance rotates that one', index(r.out, 'home') >= 0 && index(r.out, 'no instance') < 0);
	eq('cli_instance picks the only one', _common.cli_instance(config({ home: { '.type': 'instance' } }), []),
		{ name: 'home' });
	eq('and takes a named one', _common.cli_instance(config({ home: { '.type': 'instance' },
		media: { '.type': 'instance' } }), [ 'media' ]), { name: 'media' });
}

if (fails) {
	printf('%d failure(s)\n', fails);
	exit(1);
}
print('all instance-name tests passed\n');
