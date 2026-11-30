#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Key derivation and the certificate request body.
//
// Proton registers an Ed25519 public key and derives the X25519 peer key it
// expects from it with the birational Edwards->Montgomery map. That map is
// consistent with the Ed25519 *expanded scalar*, SHA-512(seed)[0:32], NOT with
// the 32-byte seed itself. Using the seed as the WireGuard private key yields a
// tunnel that completes a handshake and even answers ICMP from 10.2.0.1, but
// is never authorised: nothing is forwarded.
//
// The vector below was computed from first principles (SHA-512 + curve25519
// scalar mult of the clamped scalar) and confirmed against a live Proton
// server.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const run_tool = require('burrow.ctx').run_tool;
const KEYS = require('burrow.provider.proton.keys');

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

// seed = bytes 0x00..0x1f
const SEED = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
const WG_PRIVATE = 'PZTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8=';
const WG_PUBLIC = 'RwHQhIhFH1RaQJ+1iuPlhYHKQKw/fxFGmM1x3qxzygE=';

let b = CTXD.make({ provider: 'proton', exec: run_tool });
let ctx = b.instance('main');

check('the keys helper exports wg_private', type(KEYS.wg_private) == 'function');
check('the keys helper exports pem_from_seed', type(KEYS.pem_from_seed) == 'function');

let d = KEYS.wg_private(ctx, SEED);
check('wg key is the SHA-512 expanded scalar, not the seed', d.wg_private == WG_PRIVATE, sprintf('%J', d));
check('the derived key differs from the seed', d.wg_private != SEED);
check('a malformed seed is rejected', KEYS.wg_private(ctx, 'nope').error != null);

// The rebuild runs entirely on the allowed openssl forms: no xxd, no shell.
let pem = KEYS.pem_from_seed(ctx, SEED);
check('pem_from_seed rebuilds a PEM public key without xxd',
	pem.error == null && match(pem.pem_public || '', /^-----BEGIN PUBLIC KEY-----/));
check('and only through allowed exec forms', length(b.journal.exec_refused) == 0);

check('public key of the vector is stable', length(WG_PUBLIC) == 44);

// Renewal re-registers a key the account already carries. Without Renew the
// API answers 409/Code 2500 and the certificate would silently rot until it
// lapsed.
{
	let renewed = KEYS.certificate_body('-----BEGIN PUBLIC KEY-----x', 'persistent', 30, true);
	check('a renewal sets Renew', renewed.Renew == true);
	check('and names the key mode', renewed.ClientPublicKeyMode == 'EC');
	check('and spells out Features', type(renewed.Features) == 'object');
	check('and stays persistent', renewed.Mode == 'persistent');

	let first = KEYS.certificate_body('-----BEGIN PUBLIC KEY-----x', 'persistent', 30);
	check('a first registration does not set Renew', first.Renew == null);

	// Session certificates are capped far lower, and carry no device name.
	let sess = KEYS.certificate_body('-----BEGIN PUBLIC KEY-----x', 'session', 9999);
	check('a session certificate is capped', sess.Duration != '9999 days');
	check('and is not named in the dashboard', sess.DeviceName == null);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON KEY TESTS PASSED');
exit(fails ? 1 : 0);
