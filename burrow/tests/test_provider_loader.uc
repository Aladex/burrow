#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The provider loader (burrow.provider): from `option provider` to a module the
// core may call, or to the reasons it may not. The providers it is pointed at
// live in fixtures/loader/burrow/provider/, one per way of being refused.
// Run via tests/run.sh.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
// The fake provider and its helper, required by name by the loader fixtures.
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
const TREE = HERE + '/fixtures/loader/*.uc';
push(REQUIRE_SEARCH_PATH, TREE);

const P = require('burrow.provider');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function says(r, text) {
	return r && r.ok === false && type(r.problems) == 'array' &&
		length(filter(r.problems, function(p) { return index(p, text) >= 0; })) > 0;
}

// ── a provider that passes ───────────────────────────────────────────────
{
	let r = P.load('fake');
	check('a valid provider loads', r && r.ok === true, sprintf('%J', r ? r.problems : null));
	check('and is the module itself', r.ok && r.provider.id == 'fake' && type(r.provider.login) == 'function');
	check('the file it checked is the file on the search path',
		r.ok && r.files[0] == HERE + '/fixtures/loader/burrow/provider/fake.uc', sprintf('%J', r.files));
	check('it is found where require() would find it',
		P.locate('fake') == HERE + '/fixtures/loader/burrow/provider/fake.uc');
	check('a second load answers from the cache', P.load('fake') === r);
	check('for_instance() loads the instance\'s provider', P.for_instance('main', 'fake').ok === true);
}

// ── no provider set ──────────────────────────────────────────────────────
{
	let r = P.for_instance('main', null);
	check('an instance without option provider is not runnable', r.ok === false && r.runnable === false);
	check('and the reason names the instance and the option', says(r, 'instance "main" has no option provider'),
		sprintf('%J', r.problems));
	r = P.for_instance('main', '');
	check('an empty option provider is the same', r.ok === false && r.runnable === false);
	check('the loader has no default provider', P.load(null).ok === false && P.load('').ok === false);
}

// ── refusals ─────────────────────────────────────────────────────────────
{
	let r = P.load('Bad_Id');
	check('an id of the wrong shape is refused', says(r, 'not a valid provider id'), sprintf('%J', r.problems));
	r = P.load('../etc');
	check('a path is not an id', r.ok === false);
	r = P.load('missing');
	check('a provider that is not installed is refused', says(r, 'is not installed'), sprintf('%J', r.problems));
	r = P.for_instance('main', 'missing');
	check('and its instance is not runnable', r.runnable === false);

	let before = global.LOADED_BADIMPORT;
	r = P.load('badimport');
	check('a provider importing a forbidden module is refused',
		says(r, 'imports the forbidden module "fs"'), sprintf('%J', r.problems));
	check('before any of it runs', before == null && global.LOADED_BADIMPORT == null);

	r = P.load('badhelper');
	check('a forbidden call in a helper is refused', says(r, 'badhelper/util.uc') && says(r, 'system'),
		sprintf('%J', r.problems));
	check('the helper is found under the provider\'s own directory',
		length(P.owned_files(HERE + '/fixtures/loader/burrow/provider/badhelper.uc')) == 2);

	r = P.load('oldversion');
	check('a provider for another contract version is refused', says(r, 'contract_version is 1'),
		sprintf('%J', r.problems));
	r = P.load('incomplete');
	check('a module that is not a provider is refused', says(r, 'function login() is missing'),
		sprintf('%J', r.problems));
	r = P.load('wrongid');
	check('a provider that calls itself by another id is refused', says(r, 'calls itself "fake"'),
		sprintf('%J', r.problems));
	r = P.load('broken');
	check('a provider that throws while loading is refused', says(r, 'does not load'), sprintf('%J', r.problems));
	check('refusals are not cached', P.load('broken') !== r);
}

// ── invoke ───────────────────────────────────────────────────────────────
{
	let prov = { thrower: function() { die('kaboom\nsecond line'); }, adder: function(a, b) { return a + b; } };
	let r = P.invoke(prov, 'thrower', []);
	check('a throw becomes error code provider', r.ok === false && r.error.code == 'provider');
	check('with a one-line message', index(r.error.message, '\n') < 0 && index(r.error.message, 'kaboom') >= 0);
	check('arguments are passed through', P.invoke(prov, 'adder', [ 2, 3 ]) == 5);
	r = P.invoke(prov, 'nothing', []);
	check('a missing function is unsupported', r.ok === false && r.error.code == 'unsupported');
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL LOADER TESTS PASSED');
exit(fails ? 1 : 0);
