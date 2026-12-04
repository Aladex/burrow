// SPDX-License-Identifier: MIT
// The provider's one source of chance: identifiers that must not repeat
// across callers (a request's id, a session's identity, the application id
// the service knows the router by), never secrets. They come from the
// kernel through ctx.random; math's generator is seeded from the clock
// alone, so two processes started in the same millisecond would draw alike.
// No randomness to be had is null, never a weaker stand-in: the caller then
// goes without whatever needed it.

'use strict';

// The alphabet of the application ids AdGuard's own clients make (nanoid):
// 64 characters, so each byte's low six bits pick one evenly.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';

// `n` characters of ALPHABET, or null.
function string(ctx, n) {
	let raw = ctx.random(n);
	if (type(raw) != 'string' || length(raw) != n)
		return null;
	let out = '';
	for (let i = 0; i < n; i++)
		out += substr(ALPHABET, ord(raw, i) & 63, 1);
	return out;
}

// A whole number below 2^48, or null: wide enough that two drawn apart do
// not meet, small enough to stay exact in JSON and JavaScript.
function int48(ctx) {
	let raw = ctx.random(6);
	if (type(raw) != 'string' || length(raw) != 6)
		return null;
	let r = 0;
	for (let i = 0; i < 6; i++)
		r = r * 256 + ord(raw, i);
	return r;
}

return { ALPHABET, string, int48 };
