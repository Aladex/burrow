// SPDX-License-Identifier: MIT
// The key material of a Proton VPN certificate, computed through ctx.exec.
//
// Proton registers an Ed25519 public key (an SPKI PEM; a raw WireGuard key is
// refused with 400/Code 2001) and derives the X25519 peer key it expects with
// the Edwards->Montgomery map. That map matches the Ed25519 *expanded scalar*,
// SHA-512(seed)[0:32], not the seed itself: a tunnel keyed with the raw seed
// completes its handshake and answers ICMP but is never authorised. The
// scalar is stored unclamped; `wg pubkey` and the kernel clamp it on use.
//
// The 32-byte seed is the identity Proton knows the instance by, and renewal
// must re-register that very key, so the seed is kept (base64) in the
// instance's secret store. It is the tail of the 48-byte PKCS#8 DER of the
// private key, behind a header that is fixed for Ed25519, which is why the
// public key can be rebuilt from it.
//
// Every step is one allowed ctx.exec form reading stdin and writing stdout;
// key material only ever travels on stdin. Base64 and the byte slicing are
// done here, in ucode.

'use strict';

// 302e020100300506032b657004220420: the PKCS#8 header of an Ed25519 key.
const PKCS8_PREFIX = '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20';
const WG_KEY_RE = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;

// Certificates: persistent ones live up to a year and show up in the Proton
// dashboard under DeviceName; session ones are capped far lower.
const CERT_MAX_DAYS = 365;
const CERT_SESSION_DAYS = 7;
const DEVICE_NAME = 'OpenWrt';

function run(ctx, argv, stdin) {
	let r = ctx.exec(argv, stdin);
	return (type(r) == 'object' && r.code === 0 && type(r.stdout) == 'string') ? r.stdout : null;
}

function is_seed(seed_b64) {
	return type(seed_b64) == 'string' && length(seed_b64) == 44 && match(seed_b64, WG_KEY_RE) != null;
}

// The WireGuard private key of a seed: base64(SHA-512(seed)[0:32]).
function wg_private(ctx, seed_b64) {
	if (!is_seed(seed_b64))
		return { error: 'invalid key seed' };
	let seed = b64dec(seed_b64);
	if (seed == null || length(seed) != 32)
		return { error: 'invalid key seed' };
	let digest = run(ctx, [ 'openssl', 'dgst', '-sha512', '-binary' ], seed);
	if (digest == null || length(digest) != 64)
		return { error: 'could not derive the WireGuard key from the Ed25519 seed' };
	return { wg_private: b64enc(substr(digest, 0, 32)) };
}

// The Ed25519 public key PEM of a stored seed, for a renewal or a tombstone.
function pem_from_seed(ctx, seed_b64) {
	if (!is_seed(seed_b64))
		return { error: 'invalid key seed' };
	let seed = b64dec(seed_b64);
	if (seed == null || length(seed) != 32)
		return { error: 'invalid key seed' };
	let pem = run(ctx, [ 'openssl', 'pkey', '-inform', 'DER', '-pubout' ], PKCS8_PREFIX + seed);
	pem = (pem != null) ? trim(pem) : null;
	if (pem == null || !match(pem, /^-----BEGIN PUBLIC KEY-----/))
		return { error: 'could not rebuild the public key from the stored seed' };
	return { pem_public: pem };
}

// The WireGuard public key, informational: netifd derives it from the private
// key and Proton from the registered Ed25519 key. Null when wireguard-tools
// is not around; that never fails a registration.
function wg_public(ctx, private_key) {
	let out = run(ctx, [ 'wg', 'pubkey' ], private_key + '\n');
	out = (out != null) ? trim(out) : null;
	return (out != null && match(out, WG_KEY_RE)) ? out : null;
}

// A new key: { key_seed, pem_public, wg_private } or { error }.
// Proton also offers to generate the pair server-side; that is deliberately
// not used, because it would hand the private key to the API.
function generate(ctx) {
	let priv = run(ctx, [ 'openssl', 'genpkey', '-algorithm', 'ED25519' ], null);
	if (priv == null || !match(priv, /-----BEGIN PRIVATE KEY-----/))
		return { error: 'openssl failed to generate an Ed25519 key (is openssl-util installed?)' };
	let pem = run(ctx, [ 'openssl', 'pkey', '-pubout' ], priv);
	pem = (pem != null) ? trim(pem) : null;
	let der = run(ctx, [ 'openssl', 'pkey', '-outform', 'DER' ], priv);
	priv = null;
	if (pem == null || !match(pem, /^-----BEGIN PUBLIC KEY-----/))
		return { error: 'could not read the generated public key' };
	// Exactly the fixed header plus the seed; any other layout (an encoder
	// that appends the public key, say) would make "the last 32 bytes" the
	// wrong bytes, so it is refused rather than guessed at.
	if (der == null || length(der) != 48 || substr(der, 0, 16) != PKCS8_PREFIX)
		return { error: 'unexpected PKCS#8 layout from openssl' };
	let seed_b64 = b64enc(substr(der, 16, 32));
	der = null;
	let wg = wg_private(ctx, seed_b64);
	if (wg.error)
		return wg;
	return { key_seed: seed_b64, pem_public: pem, wg_private: wg.wg_private };
}

// The request body for /vpn/v1/certificate. Every field was learned against
// the live API: with Features omitted the API echoes an empty array instead
// of the settings object; RandomNAT true is Proton's inverted "no moderate
// NAT"; SplitTCP is the VPN Accelerator; NetShield stays off (a DNS filter
// not exposed yet). `renew` re-registers a key the account already carries:
// without it the API answers 409/Code 2500 ("ClientPublicKey conflict").
function certificate_body(pubkey, mode, days, renew, duration) {
	let want = (mode == 'persistent') ? 'persistent' : 'session';
	let cap = (want == 'persistent') ? CERT_MAX_DAYS : CERT_SESSION_DAYS;
	let d = +days || cap;
	if (d < 1)
		d = 1;
	if (d > cap)
		d = cap;
	let body = {
		ClientPublicKey: pubkey,
		ClientPublicKeyMode: 'EC',
		Duration: duration ? duration : ('' + d + ' days'),
		Features: { NetShieldLevel: 0, RandomNAT: true, PortForwarding: false, SplitTCP: true }
	};
	if (want == 'persistent') {
		body.Mode = 'persistent';
		body.DeviceName = DEVICE_NAME;
	}
	if (renew)
		body.Renew = true;
	return body;
}

return {
	PKCS8_PREFIX, CERT_MAX_DAYS, CERT_SESSION_DAYS, DEVICE_NAME,
	certificate_body, is_seed, wg_private, wg_public, pem_from_seed, generate
};
