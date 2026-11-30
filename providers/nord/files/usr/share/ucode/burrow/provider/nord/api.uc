// SPDX-License-Identifier: MIT
// The two NordVPN API calls the provider makes, through ctx.http:
//
//   GET /v1/users/services/credentials — with HTTP Basic "token:<access
//       token>" (the token from the NordVPN dashboard). Answers the account's
//       NordLynx private key. Used to check a token at sign-in and to fetch
//       the key for an instance.
//   GET /v1/servers — public, paged (limit/offset), filtered to WireGuard.
//
// The token travels only in the Authorization header, which ctx.http writes
// to a root-only config file for curl, never to a command line; it is never
// logged here.
//
// Nord sits behind Cloudflare, which answers a burst of requests with an
// HTML rate-limit page (sometimes 429, sometimes 403 with "error 1015")
// instead of JSON: that is rate_limited, not a refusal of the token.

'use strict';

const BASE = 'https://api.nordvpn.com/v1';
const CREDENTIALS_URL = BASE + '/users/services/credentials';
const SERVERS_URL = BASE + '/servers';
const PAGE_SIZE = 250;
// One page of 250 full server records is around a megabyte; the large mode
// keeps it out of the 1 MiB normal cap, and this bounds it well above that.
const PAGE_MAX = 8 * 1024 * 1024;
const KEY_RE = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;

// A string on one line with no NUL byte, the precondition of every shape
// check here. A NUL ends the text for a regex on every ucode, and lc()/uc()
// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so a
// value carrying one would pass a pattern or come out case-folded differently
// from one ucode to the next; it is refused before either.
function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

function fail(code, message, retry_after) {
	let e = { code: code, message: message };
	if (type(retry_after) == 'int' && retry_after > 0)
		e.retry_after = retry_after;
	return { ok: false, error: e };
}

function retry_after(res) {
	let v = (type(res.headers) == 'object') ? res.headers['retry-after'] : null;
	return (plain(v) && match(v, /^[0-9]{1,6}$/)) ? int(v) : null;
}

function rate_limit_page(body) {
	let l = lc(type(body) == 'string' ? substr(body, 0, 65536) : '');
	return index(l, 'error 1015') >= 0 || index(l, 'rate limit') >= 0 ||
		index(l, 'banned you temporarily') >= 0;
}

// What an answer that is not a 200 means. `refusal` is the failure a 401 or
// 403 of the API itself maps to in this call: what was refused differs per
// request, so the caller names it.
function failure(res, what, refusal) {
	if (res.status == 0)
		return fail('network', what + ': ' + (res.error || 'no response'));
	if (res.status == 429 || rate_limit_page(res.body))
		return fail('rate_limited', 'NordVPN is rate limiting requests; wait a few minutes and try again',
			retry_after(res));
	if (res.status == 401 || res.status == 403)
		return refusal;
	if (res.status >= 500)
		return fail('network', what + ': NordVPN answered HTTP ' + res.status);
	return fail('provider', what + ': NordVPN answered HTTP ' + res.status);
}

// The credentials call refused the token: `refused` says whether that is a
// payload the user just typed or the stored session.
function refused_token(refused) {
	return fail(refused, (refused == 'bad_credentials')
		? 'NordVPN refused the access token'
		: 'NordVPN no longer accepts the stored access token; sign in again');
}

// The public server list was refused. It is fetched without a token, so this
// says nothing about the session, and sending the user to sign in again
// would be the wrong advice.
function refused_list(status) {
	return fail('provider', 'NordVPN refused the public server list (HTTP ' + status +
		'); the list is fetched without an access token, so signing in again will not help');
}

// The NordLynx private key the token gives access to: { ok, private_key } or
// a failure, `refused` being the code for a token the API rejects.
function credentials(ctx, token, refused) {
	let res = ctx.http({
		method: 'GET', url: CREDENTIALS_URL, timeout: 30,
		headers: { Authorization: 'Basic ' + b64enc('token:' + token), Accept: 'application/json' }
	});
	if (res.status != 200)
		return failure(res, 'the credentials request failed', refused_token(refused));
	let key = (type(res.json) == 'object') ? res.json.nordlynx_private_key : null;
	if (!plain(key) || !match(key, KEY_RE))
		return fail('provider', 'NordVPN sent no usable WireGuard key with the credentials');
	return { ok: true, private_key: key };
}

// One page of the WireGuard server list: { ok, servers: [raw…] }.
function servers_page(ctx, offset) {
	let res = ctx.http({
		method: 'GET', large: true, max_size: PAGE_MAX, timeout: 60,
		url: sprintf('%s?limit=%d&offset=%d&filters[servers_technologies][identifier]=wireguard_udp',
			SERVERS_URL, PAGE_SIZE, offset),
		headers: { Accept: 'application/json' }
	});
	if (res.status != 200)
		return failure(res, 'the server list request failed', refused_list(res.status));
	let list = null;
	try {
		list = json(res.body);
	} catch (e) {
		list = null;
	}
	if (type(list) != 'array')
		return rate_limit_page(res.body)
			? fail('rate_limited', 'NordVPN is rate limiting requests; wait a few minutes and try again')
			: fail('provider', 'NordVPN sent a server list that is not a list');
	return { ok: true, servers: list };
}

return { BASE, CREDENTIALS_URL, SERVERS_URL, PAGE_SIZE, plain, fail, credentials, servers_page, rate_limit_page };
