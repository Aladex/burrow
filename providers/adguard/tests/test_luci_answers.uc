#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The answers the LuCI plugin's tests feed the page (tests/luci/fixtures/
// answers.json) are this provider's own: each is made here by the provider
// module against the fixture service and compared with the file, so a
// change of the provider's answers fails here until the file is made again.
// A time is kept as seconds from the clock of the moment ({ from_now }),
// the page's tests put it back onto theirs; a session's epoch, which the
// provider draws at random, is kept as 1. Errors are given the shape rpcd
// relays them in (burrow.uc answer_of: the message, the code, the wait), and
// a session state the two fields its session_state adds.
//
// To make the file again, from the root of this repository:
//   ucode -L 'burrow/tests/mocks/*.uc' -L 'burrow/files/usr/share/ucode/*.uc' \
//       -L 'providers/adguard/files/usr/share/ucode/*.uc' -D DUMP=1 \
//       -S providers/adguard/tests/test_luci_answers.uc \
//       > providers/adguard/tests/luci/fixtures/answers.json

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const H = loadfile(HERE + '/fixtures/adguard_harness.uc')();
const FILE = HERE + '/luci/fixtures/answers.json';
const DUMPING = (global.DUMP != null);

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
		return true;
	}
	fails++;
	printf('FAIL %s\n', label);
	if (detail != null)
		printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	return false;
}

// What rpcd hands the page for a provider's answer.
function relayed(res) {
	if (type(res) == 'object' && res.ok === false && type(res.error) == 'object') {
		let out = { ok: false, error: res.error.message, code: res.error.code };
		if (res.error.retry_after != null)
			out.retry_after = res.error.retry_after;
		return out;
	}
	return res;
}

// Every `expires_at` as seconds from `now`.
function timeless(v, now) {
	if (type(v) == 'array')
		return map(v, (x) => timeless(x, now));
	if (type(v) != 'object')
		return v;
	let out = {};
	for (let k in sort(keys(v))) {
		if (k == 'expires_at' && type(v[k]) == 'int')
			out[k] = { from_now: v[k] - now };
		else if (k == 'session_epoch' && type(v[k]) == 'int')
			out[k] = 1;
		else
			out[k] = timeless(v[k], now);
	}
	return out;
}

let rec = {};
function keep(name, h, res) {
	rec[name] = timeless(relayed(res), h.now());
}
function keep_session(name, h) {
	let st = h.P.session_status(h.A());
	st.provider = 'adguard';
	st.account_id = 'adguard1';
	keep(name, h, st);
}

// The sign-in, step by step.
{
	let h = H.make();
	keep_session('session_signed_out', h);
	let s = h.P.login(h.A(), { step: 'start' });
	keep('start', h, s);
	keep_session('session_pending', h);
	h.advance(10);
	keep('poll_pending', h, h.P.login(h.A(), { step: 'poll' }));
	keep('resume', h, h.P.login(h.A(), { step: 'resume' }));
	h.w.confirm(h.w.last_code);
	h.advance(10);
	keep('poll_confirmed', h, h.P.login(h.A(), { step: 'poll' }));
	keep_session('session_signed_in', h);
	keep('account_premium', h, h.P.account_info(h.A()));
	keep('resume_none', h, h.P.login(h.A(), { step: 'resume' }));
}
{
	// The service asks for slower polls: the interval grows by five seconds.
	let h = H.make();
	h.w.confirm_after = 9;
	h.P.login(h.A(), { step: 'start' });
	h.advance(10);
	h.P.login(h.A(), { step: 'poll' });
	h.w.codes[h.w.last_code].interval = 20;
	h.advance(10);
	keep('poll_slow_down', h, h.P.login(h.A(), { step: 'poll' }));
}
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.w.deny(h.w.last_code);
	h.advance(10);
	keep('poll_denied', h, h.P.login(h.A(), { step: 'poll' }));
}
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.w.expire(h.w.last_code);
	h.advance(10);
	keep('poll_expired_at_service', h, h.P.login(h.A(), { step: 'poll' }));
}
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.advance(1800);
	keep('poll_past_expiry', h, h.P.login(h.A(), { step: 'poll' }));
}
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	keep('cancel', h, h.P.login(h.A(), { step: 'cancel' }));
}
{
	let h = H.make();
	h.w.license.premium = false;
	h.signin();
	keep('account_free', h, h.P.account_info(h.A()));
	let h2 = H.make();
	h2.w.license.status = 'LIMIT_EXCEEDED';
	h2.w.license.max_devices = 3;
	h2.signin();
	keep('account_limit', h2, h2.P.account_info(h2.A()));
}

let made = sprintf('%.J\n', rec);
if (DUMPING) {
	print(made);
	exit(0);
}
let kept = readfile(FILE);
ok('the plugin tests\' answers are what the provider answers now (tests/luci/fixtures/answers.json)',
	kept != null && sprintf('%J', json(kept)) == sprintf('%J', rec), 'make the file again as the header says');
ok('every step of the sign-in is there', length(keys(rec)) == 16, keys(rec));

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD LUCI ANSWER TESTS PASSED');
exit(fails ? 1 : 0);
