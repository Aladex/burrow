// SPDX-License-Identifier: MIT
// Instance lifecycle: several tunnels side by side, each with its own key,
// registration, interface and settings. The backend has always been written
// per instance; these tests pin the contract down and cover the rpcd surface
// that exposes it. Instances use the offline 'local' test provider
// (tests/fixtures/loader), so registering and unregistering a key runs the
// real provider path without a network.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';
import { unlink, readfile, writefile, mkdir } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const _apply = require('burrow.apply');
const _common = require('burrow.common');
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');

let ok = true;
function check(name, cond) {
	printf('%s %s\n', cond ? 'ok  ' : 'FAIL', name);
	if (!cond)
		ok = false;
}

const statedir = getenv('BURROW_STATE_DIR') || '/etc/burrow';

// How often the 'local' provider has been asked for `what` (it counts its
// calls in its provider-scope store).
function local_calls(what) {
	let doc = null;
	try {
		// The local provider's counters are kept by its account (local1).
		doc = json(readfile(statedir + '/accounts/local1.json') || 'null');
	} catch (e) {
		doc = null;
	}
	let calls = (type(doc) == 'object' && type(doc.provider) == 'object') ? doc.provider.calls : null;
	return (type(calls) == 'object' && calls[what]) ? calls[what] : 0;
}

function reset_uci() {
	global.MOCK_UCI = {
		burrow: {
			globals: { '.type': 'globals' },
			main: { '.type': 'instance', interface: 'burrow', provider: 'local' }
		},
		network: {}
	};
	return cursor();
}

function resolved(uci, name) {
	return _instance.resolve(uci, name);
}

// ── creation ─────────────────────────────────────────────────────────────
{
	let uci = reset_uci();
	let r = _apply.create_instance(uci, 'media', 'local1');
	check('create_instance succeeds', r.ok == true);
	check('and derives the interface name from the instance', r.interface == 'pv_media');
	check('the section is an instance', uci.get('burrow', 'media') == 'instance');
	check('with the interface stored', uci.get('burrow', 'media', 'interface') == 'pv_media');
	check('and enabled by default', uci.get('burrow', 'media', 'enabled') == '1');
	check('and the account stored, no provider', uci.get('burrow', 'media', 'account') == 'local1' &&
		uci.get('burrow', 'media', 'provider') == null);

	check('a duplicate name is refused',
		(_apply.create_instance(uci, 'media', 'local1') || {}).error != null);
	check('the globals section name is reserved',
		(_apply.create_instance(uci, 'globals', 'local1') || {}).error != null);
	check('so is the accounts section\'s',
		(_apply.create_instance(uci, 'accounts', 'local1') || {}).error != null);
	check('an invalid name is refused',
		(_apply.create_instance(uci, 'no spaces!', 'local1') || {}).error != null);
	// 'pv_' + name has to stay within the netifd interface name limit.
	check('a name too long for an interface is refused',
		(_apply.create_instance(uci, 'abcdefghijklmnopqrstuvwxyz', 'local1') || {}).error != null);

	// Two instances must never end up sharing one WireGuard interface.
	uci.set('network', 'pv_other', 'interface');
	check('an interface that already exists is refused',
		(_apply.create_instance(uci, 'other', 'local1') || {}).error != null);

	check('an account that does not exist is refused',
		(_apply.create_instance(uci, 'nowhere', 'missing1') || {}).error != null &&
		uci.get('burrow', 'nowhere') == null);
	check('a provider is no account',
		(_apply.create_instance(uci, 'nowhere', 'local') || {}).error != null && uci.get('burrow', 'nowhere') == null);

	// Without an account the instance exists but cannot run, so it is not
	// switched on.
	let bare = _apply.create_instance(uci, 'bare');
	check('without an account the instance is created but stays off',
		bare.ok == true && bare.account == null && uci.get('burrow', 'bare', 'enabled') == '0');
}

// ── the device limit: one instance per slot, per account ─────────────────
{
	let uci = reset_uci();
	uci.set('burrow', 'rotlimit1', 'account');
	uci.set('burrow', 'rotlimit1', 'provider', 'rotlimit');
	uci.set('burrow', 'rotlimit2', 'account');
	uci.set('burrow', 'rotlimit2', 'provider', 'rotlimit');
	uci.commit('burrow');
	let first = _apply.create_instance(uci, 'one', 'rotlimit1');
	check('the first instance of a one-slot account is created', first.ok == true);
	let second = _apply.create_instance(uci, 'two', 'rotlimit1');
	check('a second one is refused with device_limit',
		second.ok == null && second.code == 'device_limit' && second.error != null);
	check('and nothing of it is created', uci.get('burrow', 'two') == null);
	check('another account of the same provider has its own slots',
		(_apply.create_instance(uci, 'two', 'rotlimit2') || {}).ok == true);
	check('and another provider\'s account is not counted against it',
		(_apply.create_instance(uci, 'three', 'local1') || {}).ok == true);
	// An unfinished move to the account takes a slot too.
	uci.set('burrow', 'rotlimit3', 'account');
	uci.set('burrow', 'rotlimit3', 'provider', 'rotlimit');
	uci.set('burrow', 'three', 'account_pending', 'rotlimit3');
	uci.commit('burrow');
	check('a move pending to an account takes its slot', (_apply.create_instance(uci, 'four', 'rotlimit3') || {}).code ==
		'device_limit' && uci.get('burrow', 'four') == null);
	// An account being removed is taken by nobody.
	mkdir(replace(_common.account_hold_path('local1'), /\/[^\/]+$/, ''));
	writefile(_common.account_hold_path('local1'), '1\n');
	check('nor an account being removed', (_apply.create_instance(uci, 'five', 'local1') || {}).code == 'account_removed' &&
		uci.get('burrow', 'five') == null);
	unlink(_common.account_hold_path('local1'));
}

// ── per-instance keys and registrations ──────────────────────────────────
{
	unlink(_registration.STORE);
	let uci = reset_uci();
	_apply.create_instance(uci, 'media', 'local1');

	check('main gets a keypair', (_apply.ensure_registration(uci, resolved(uci, 'main')) || {}).ok == true);
	let k1 = uci.get('network', 'burrow', 'private_key');
	check('media gets a keypair', (_apply.ensure_registration(uci, resolved(uci, 'media')) || {}).ok == true);
	let k2 = uci.get('network', 'pv_media', 'private_key');

	check('each instance has its own key', k1 != null && k2 != null && k1 != k2);
	check('creating the second key leaves the first alone',
		uci.get('network', 'burrow', 'private_key') == k1);

	let c1 = _registration.read('main') || {};
	let c2 = _registration.read('media') || {};
	check('registrations are recorded per instance',
		c1.registration != null && c2.registration != null && c1.registration.id != c2.registration.id);
	check('and so are the public keys', c1.public_key != null && c2.public_key != null &&
		c1.public_key != c2.public_key);
	check('the private keys stay on the interfaces only',
		index(readfile(_registration.STORE) || '', k1) < 0 && index(readfile(_registration.STORE) || '', k2) < 0);

	_registration.forget('media');
	check('forgetting one instance keeps the other',
		_registration.read('media') == null &&
		((_registration.read('main') || {}).registration || {}).id == c1.registration.id);

	unlink(_registration.STORE);
}

// ── deletion: 'main' is reset, the others are removed ────────────────────
{
	let uci = reset_uci();
	_apply.create_instance(uci, 'media');
	uci.set('burrow', 'media', 'locations', 'nl');

	let d = _apply.delete_instance(uci, 'media');
	check('delete_instance reports the name', d.deleted == 'media');
	check('and the section is gone', uci.get('burrow', 'media') == null);

	uci.set('burrow', 'main', 'locations', 'de');
	let m = _apply.delete_instance(uci, 'main');
	// Symmetric with `deleted`: the field names the instance it acted on.
	check('deleting main resets instead', m.reset == 'main' && m.deleted == null);
	check('main survives as a section', uci.get('burrow', 'main') == 'instance');
	check('but its settings are back to default',
		uci.get('burrow', 'main', 'locations') == null);

	check('an unknown instance is an error',
		(_apply.delete_instance(uci, 'nope') || {}).error != null);
}

// ── rpcd surface ─────────────────────────────────────────────────────────
{
	let mod = loadfile(RPCD)();
	let m = (mod && mod.burrow) ? mod.burrow : {};
	check('rpcd exposes create_instance', m.create_instance != null);
	check('rpcd exposes delete_instance', m.delete_instance != null);
	if (m.create_instance)
		check('create_instance takes an instance argument',
			m.create_instance.args != null && m.create_instance.args.instance != null);
	if (m.create_instance)
		check('and a provider argument',
			m.create_instance.args != null && m.create_instance.args.provider != null);
	if (m.delete_instance)
		check('delete_instance takes an instance argument',
			m.delete_instance.args != null && m.delete_instance.args.instance != null);

	if (m.create_instance && m.delete_instance) {
		reset_uci();
		let r = m.create_instance.call({ args: { instance: 'media', account: 'local1' } });
		check('the rpc creates the instance in the account', r.ok == true && r.interface == 'pv_media' &&
			r.account == 'local1' && r.provider == 'local', sprintf('%J', r));
		check('and refuses an empty name',
			(m.create_instance.call({ args: { instance: '', account: 'local1' } }) || {}).error != null);
		global.MOCK_UCI.burrow.rotlimit1 = { '.type': 'account', provider: 'rotlimit', label: 'Limit', n: '1' };
		m.create_instance.call({ args: { instance: 'solo', account: 'rotlimit1' } });
		check('the device_limit code reaches the caller',
			(m.create_instance.call({ args: { instance: 'duo', account: 'rotlimit1' } }) || {}).code == 'device_limit');
		// Unlike every other method, delete must not silently fall back to
		// 'main' when the caller passes nothing — that would wipe the wrong
		// instance's settings.
		check('delete refuses an empty name',
			(m.delete_instance.call({ args: { instance: '' } }) || {}).error != null);
		let d = m.delete_instance.call({ args: { instance: 'media' } });
		check('the rpc deletes the instance', d.deleted == 'media');
	}
}

// ── routing tables: one per instance, never shared ───────────────────────
// netifd resolves named tables through /etc/iproute2/rt_tables, so two
// instances landing on the same id would quietly steer each other's traffic.
{
	const _routing = require('burrow.routing');
	const rt = getenv('BURROW_RT_TABLES');
	const readfile = require('fs').readfile;

	function ids_in(data) {
		let out = {};
		for (let line in split(data || '', '\n')) {
			let m = match(line, /^[ \t]*([0-9]+)[ \t]+([^ \t#]+)/);
			if (m)
				out[m[2]] = m[1];
		}
		return out;
	}

	unlink(rt);
	check('the first instance gets a table', _routing.ensure_rt_table('pv_a') == true);
	check('and so does the second', _routing.ensure_rt_table('pv_b') == true);
	let ids = ids_in(readfile(rt));
	check('both are registered', ids.pv_a != null && ids.pv_b != null);
	check('with different ids', ids.pv_a != ids.pv_b);

	// Re-registering must be a no-op, not a duplicate line with a new id.
	_routing.ensure_rt_table('pv_a');
	let again = ids_in(readfile(rt));
	check('re-registering keeps the same id', again.pv_a == ids.pv_a);

	// An id already taken by the user must not be handed out.
	unlink(rt);
	_common.atomic_write(rt, '100\tmine\n');
	_routing.ensure_rt_table('pv_c');
	let mixed = ids_in(readfile(rt));
	check('a user entry keeps its id', mixed.mine == '100');
	check('and is not reused', mixed.pv_c != '100');

	// Teardown removes only what we stamped.
	_routing.drop_rt_table('pv_c');
	let left = ids_in(readfile(rt));
	check('dropping removes our line', left.pv_c == null);
	check('and leaves the user entry alone', left.mine == '100');

	// A numeric table needs no registration at all.
	check('a numeric table is left to netifd', _routing.ensure_rt_table('101') == true);

	// ── the sink is line-oriented, so the name reaching it must be one line ──
	//
	// rt_tables is read a line at a time by iproute2 and written a line at a
	// time here, so a name with a newline in it is not a badly-named table, it
	// is a SECOND table entry — under an id nothing here allocated and a name
	// nothing here will ever clean up, because drop_rt_table matches the name
	// it was given. The numeric short-circuit above has the same shape: under
	// REG_NEWLINE `^[0-9]+$` matches a LINE, so "101\njunk" would be waved
	// through as "netifd resolves this one itself".
	//
	// The entry point guards this too (load_settings runs the option through
	// validate_routing_table), so nothing in the product can get here with
	// such a name. This is the sink's own guard: it is the last thing between
	// a name and a file that cannot express one, and the same validator says
	// what a name is, so the two cannot drift.
	unlink(rt);
	_common.atomic_write(rt, '100\tmine\n');
	check('a multiline table name is refused outright',
		_routing.ensure_rt_table('pv_x\n200\tevil') == false);
	let after = readfile(rt) || '';
	check('and nothing of it reaches the file', index(after, 'evil') < 0);
	check('the user entry is untouched', ids_in(after).mine == '100');
	check('a multiline NUMERIC table name is refused too',
		_routing.ensure_rt_table('101\n200\tevil') == false);
	check('and it writes nothing either', index(readfile(rt) || '', 'evil') < 0);

	// Teardown is told the same rule, so a name it cannot have written is not
	// a name it goes looking for.
	unlink(rt);
	_common.atomic_write(rt, '100\tmine # burrow_managed\n');
	_routing.drop_rt_table('mine\njunk');
	check('dropping a multiline name removes nothing',
		ids_in(readfile(rt)).mine == '100');

	unlink(rt);
}

// ── deleting or clearing an instance gives its registration up ──────────
// Every registration occupies a slot on the account. Deleting the instance,
// or clearing its credentials, unregisters the key with the provider and
// forgets the identity, or the dropped key would keep squatting that slot.
{
	unlink(_registration.STORE);
	let uci = reset_uci();
	_apply.create_instance(uci, 'media', 'local1');
	_apply.ensure_registration(uci, resolved(uci, 'main'));
	_apply.ensure_registration(uci, resolved(uci, 'media'));
	let main_id = ((_registration.read('main') || {}).registration || {}).id;

	let n0 = local_calls('unregister');
	_apply.delete_instance(uci, 'media');
	check('deletion unregisters the key with the provider', local_calls('unregister') == n0 + 1);
	check('and forgets the instance either way', _registration.read('media') == null);
	check('the other instance keeps its registration',
		main_id != null && ((_registration.read('main') || {}).registration || {}).id == main_id);

	// An instance that never registered has nothing to give up.
	_apply.create_instance(uci, 'fresh', 'local1');
	let n1 = local_calls('unregister');
	_apply.delete_instance(uci, 'fresh');
	check('an instance without a registration is deleted without a provider call',
		local_calls('unregister') == n1 && uci.get('burrow', 'fresh') == null);

	// Clearing the credentials keeps the instance but drops its identity.
	let n2 = local_calls('unregister');
	let c = _apply.clear_credentials(uci, 'main');
	check('clearing the credentials succeeds', c.ok == true && c.interface == 'burrow');
	check('and unregisters the key with the provider', local_calls('unregister') == n2 + 1);
	check('and forgets the registration', _registration.read('main') == null);
	check('and drops the private key from the interface',
		uci.get('network', 'burrow', 'private_key') == null);
	check('but keeps the instance', uci.get('burrow', 'main') == 'instance');

	// The next apply makes and registers a fresh key.
	let k = _apply.ensure_registration(uci, resolved(uci, 'main'));
	check('a cleared instance registers a new key on demand',
		k.ok == true && ((k.registration || {}).id != main_id) &&
		_common.validate_wg_key(uci.get('network', 'burrow', 'private_key')) != null);

	unlink(_registration.STORE);
}

// ── the account card is the provider's ──────────────────────────────────
// rpcd only forwards account_info(); what a card holds and how devices are
// counted is provider behaviour, tested with each provider.
{
	let mod = loadfile(RPCD)();
	let m = (mod && mod.burrow) ? mod.burrow : {};
	reset_uci();
	let acct = m.account ? m.account.call({ args: { provider: 'local' } }) : {};
	check('a provider without an account card answers unsupported',
		acct.code == 'unsupported' && acct.error != null);
}

unlink(_registration.STORE);
exit(ok ? 0 : 1);
