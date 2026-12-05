// SPDX-License-Identifier: MIT
// The AdGuard VPN sign-in, relayed through the real page with the
// provider's own answers: Sign in with AdGuard asks the router for a code,
// the code is shown large with a link to the sign-in page and the time
// left, and the router is asked every `interval` seconds while the dialog is
// open; a confirmed code signs in, a refused or expired one ends the code,
// Cancel sign-in drops it at the router, and closing the dialog stops the
// questions (the router goes on by itself). Show code brings the same code
// back.
//
// The clock is node's mock: the questions on a timer are counted exactly.
//
// Run: node --test providers/adguard/tests/luci/*.test.mjs

import { test, mock, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { text, findAllClass, findOneClass, htmlAssignments } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { adguardPage, answer } from './page.mjs';

const EV = { preventDefault: () => {}, stopPropagation: () => {} };

afterEach(() => mock.timers.reset());

// Every pending promise chain run to its end (setImmediate is not mocked).
const settle = () => new Promise((r) => setImmediate(r));

// The router's answers to the login steps, in order per step; the last one
// repeats. A code keeps the expiry it was given when it was made, as the
// provider keeps it (its recorded answers are timed from when each was
// made): every answer that shows the code carries the first one's.
function script(steps) {
	const left = {};
	let expires = null;
	for (const k of Object.keys(steps))
		left[k] = steps[k].slice();
	return (aid, payload) => {
		const q = left[payload.step];
		if (!q || !q.length)
			return { ok: false, error: 'unexpected step ' + payload.step, code: 'invalid_input' };
		const name = q.length > 1 ? q.shift() : q[0];
		const res = (typeof name === 'function') ? name() : answer(name);
		if (res && res.next && res.next.data && typeof res.next.data.expires_at === 'number') {
			if (expires == null || payload.step === 'start')
				expires = res.next.data.expires_at;
			res.next.data.expires_at = expires;
		}
		return res;
	};
}

function logins(L) {
	return L.rpcCalls.filter((c) => c.method === 'login').map((c) => c.args[1].step);
}

const lastModal = (L) => L.modals[L.modals.length - 1];
const goOf = (L) => findOneClass(lastModal(L).children, 'bw-login-go');
const closeOf = (L) => findOneClass(lastModal(L).children, 'bw-login-cancel');

// The page with a session that is not signed in, the dialog open at `step`,
// the clock mocked from here on.
async function dialog(steps, step, session) {
	const r = await adguardPage({ session: session || 'session_signed_out', rpc: { login: script(steps) } });
	r.ctx.afterLogin = () => Promise.resolve();
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
	r.ctx.showLoginModal('adguard1', step || '');
	await settle();
	return r;
}

// Sign in with AdGuard pressed, and its answer acted on.
async function started(steps) {
	const r = await dialog(Object.assign({ start: [ 'start' ] }, steps));
	await r.ctx.submitLogin();
	await settle();
	return r;
}

// The clock moved on by `ms`, a second at a time, each step's answers acted
// on before the next: what a page left open that long does.
async function advance(ms) {
	if (ms === 0)
		mock.timers.tick(0);
	while (ms > 0) {
		const step = Math.min(ms, 1000);
		mock.timers.tick(step);
		await settle();
		ms -= step;
	}
	await settle();
}

test('the first step explains the sign-in and its button asks the router for a code', async () => {
	const { L, ctx } = await dialog({ start: [ 'start' ] });
	assert.equal(text(goOf(L)), 'Sign in with AdGuard');
	assert.match(text(ctx.loginBody), /code/);
	assert.match(text(ctx.loginBody), /password is entered on AdGuard's page only/);
	assert.deepEqual(logins(L), [], 'something was asked before the button was pressed');
	await ctx.submitLogin();
	await settle();
	assert.deepEqual(logins(L), [ 'start' ]);
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'login').args, [ 'adguard1', { step: 'start' } ]);
});

test('the code is shown large and selectable, with the sign-in page in a new tab and the time left', async () => {
	const { L, ctx } = await started({});
	const code = findOneClass(ctx.loginBody, 'bw-adguard-code');
	assert.equal(text(code), 'ADG-0001');
	assert.match(code.attrs.style, /font-size/);
	assert.match(code.attrs.style, /user-select:all/);
	const link = findAllClass(ctx.loginBody, 'bw-adguard-signin')[0].children
		.flatMap((p) => (p && p.children) || []).find((n) => n && n.tag === 'a');
	assert.ok(link, 'no link to the sign-in page');
	assert.equal(text(link), 'Open the AdGuard sign-in page');
	assert.equal(link.attrs.href, 'https://auth.adguard.io/device_code?user_code=ADG-0001');
	assert.equal(link.attrs.target, '_blank');
	assert.match(link.attrs.rel, /noopener/);
	assert.match(text(ctx.loginBody), /Waiting for confirmation…/);
	assert.match(text(findOneClass(ctx.loginBody, 'bw-adguard-left')), /^The code expires in 29:59\.$/);
	assert.equal(text(goOf(L)), 'Check now');
	assert.equal(text(closeOf(L)), 'Close');
	assert.deepEqual(htmlAssignments(ctx.loginBody), [], 'the code went through innerHTML');
});

test('the time left counts down once a second', async () => {
	const { ctx } = await started({ poll: [ 'poll_pending' ] });
	const left = findOneClass(ctx.loginBody, 'bw-adguard-left');
	await advance(1000);
	assert.equal(text(left), 'The code expires in 29:58.');
	await advance(60000);
	assert.equal(text(left), 'The code expires in 28:58.');
});

test('the router is asked every interval while the dialog is open, and not sooner', async () => {
	const { L, ctx } = await started({ poll: [ 'poll_pending' ] });
	const code = findOneClass(ctx.loginBody, 'bw-adguard-code');
	await advance(9999);
	assert.deepEqual(logins(L), [ 'start' ], 'asked before the interval was over');
	await advance(1);
	assert.deepEqual(logins(L), [ 'start', 'poll' ]);
	await advance(10000);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'poll' ]);
	assert.equal(findOneClass(ctx.loginBody, 'bw-adguard-code'), code, 'a code still waiting was drawn again');
	assert.equal(ctx.loginRec('adguard1').cooldownUntil, 0, 'a code still waiting opened a pause');
	assert.equal(text(ctx.loginErr), '');
});

test('an interval the router makes longer is the one waited from then on', async () => {
	const { L } = await started({ poll: [ 'poll_slow_down', 'poll_pending' ] });
	await advance(10000);
	assert.deepEqual(logins(L), [ 'start', 'poll' ]);
	await advance(14999);
	assert.deepEqual(logins(L), [ 'start', 'poll' ], 'asked at the old interval after the router asked for 15 s');
	await advance(1);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'poll' ]);
});

test('a confirmed code signs in: the dialog closes and the questions stop', async () => {
	const { L, ctx } = await started({ poll: [ 'poll_pending', 'poll_confirmed' ] });
	await advance(10000);
	await advance(10000);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'poll' ]);
	assert.equal(lastModal(L).open, false);
	assert.ok(ctx._notices.some((n) => /Signed in to AdGuard VPN/.test(n.text)), JSON.stringify(ctx._notices));
	await advance(120000);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'poll' ], 'the router was asked after the sign-in');
});

test('closing the dialog stops the questions; the sign-in is not cancelled', async () => {
	const { L } = await started({ poll: [ 'poll_pending' ] });
	await advance(10000);
	closeOf(L).attrs.click(EV);
	assert.equal(lastModal(L).open, false);
	await advance(600000);
	assert.deepEqual(logins(L), [ 'start', 'poll' ], 'the router was asked with the dialog closed');
});

test('Check now asks at once, and the timer goes on from there without a second chain', async () => {
	const { L, ctx } = await started({ poll: [ 'poll_pending' ] });
	await advance(4000);
	await ctx.submitLogin();
	await settle();
	assert.deepEqual(logins(L), [ 'start', 'poll' ]);
	await advance(60000);
	assert.deepEqual(logins(L).filter((s) => s === 'poll').length, 7,
		'one question at once and one every 10 s after the timer\'s start');
});

for (const [ name, recorded, said ] of [
	[ 'a code the user denied', 'poll_denied', /denied the request/ ],
	[ 'a code the service let expire', 'poll_expired_at_service', /has expired/ ]
]) {
	test(name + ' ends the code: said, no more questions, and the button gets a new one', async () => {
		const { L, ctx } = await started({ poll: [ recorded ], start: [ 'start' ] });
		await advance(10000);
		assert.match(text(ctx.loginErr), said);
		assert.match(text(ctx.loginBody), /This code can no longer be confirmed/);
		await advance(600000);
		assert.deepEqual(logins(L), [ 'start', 'poll' ], 'the router was asked about a code that is over');
		assert.equal(text(goOf(L)), 'Get a new code');
		await ctx.submitLogin();
		await settle();
		assert.deepEqual(logins(L), [ 'start', 'poll', 'start' ]);
	});
}

test('when the time runs out the router is asked once more, which ends the code there', async () => {
	const until = Math.floor(Date.now() / 1000) + 1799;
	const { L, ctx } = await started({ poll: [ () => answer(Date.now() / 1000 >= until ? 'poll_past_expiry' : 'poll_pending') ] });
	await advance(1799000);
	const polls = logins(L).filter((s) => s === 'poll').length;
	assert.match(text(findOneClass(ctx.loginBody, 'bw-adguard-left')), /The code has expired/);
	assert.match(text(ctx.loginErr), /the sign-in code expired/);
	await advance(600000);
	assert.equal(logins(L).filter((s) => s === 'poll').length, polls, 'asked again after the code was over');
	assert.equal(text(goOf(L)), 'Get a new code');
});

test('Cancel sign-in drops the sign-in at the router and closes the dialog', async () => {
	const { L, ctx } = await started({ poll: [ 'poll_pending' ], cancel: [ 'cancel' ] });
	await findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	assert.deepEqual(logins(L), [ 'start', 'cancel' ]);
	assert.equal(lastModal(L).open, false);
	await advance(600000);
	assert.deepEqual(logins(L), [ 'start', 'cancel' ]);
});

test('a cancel the router refuses is said in the dialog, which stays open', async () => {
	const { L, ctx } = await started({ cancel: [ () => ({ ok: false, error: 'the account is busy', code: 'busy' }) ] });
	await findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	assert.equal(lastModal(L).open, true);
	assert.match(text(ctx.loginBody), /could not be cancelled: the account is busy/);
});

test('a question the router does not answer is asked again at the next interval', async () => {
	let n = 0;
	const { L, ctx } = await started({ poll: [ () => (++n === 1 ? Promise.reject(new Error('XHR request timed out'))
		: answer('poll_pending')) ] });
	await advance(10000);
	assert.match(text(ctx.loginErr), /timed out/);
	await advance(10000);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'poll' ], 'the questions stopped after one went unanswered');
	assert.match(text(ctx.loginBody), /Waiting for confirmation/);
});

// ── Show code ─────────────────────────────────────────────────────────────

test('a sign-in in progress shows Show code on the account; it opens the dialog with the same code', async () => {
	const r = await adguardPage({ session: 'session_pending', rpc: { login: script({ resume: [ 'resume' ], poll: [ 'poll_pending' ] }) } });
	const { L, ctx } = r;
	const card = findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'adguard');
	assert.match(text(card), /sign-in in progress/);
	const btn = findAllClass(card, 'cbi-button-apply')[0];
	assert.equal(text(btn), 'Show code');
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
	await btn.attrs.click(EV);
	await advance(0);
	assert.deepEqual(logins(L), [ 'resume' ]);
	assert.equal(text(findOneClass(ctx.loginBody, 'bw-adguard-code')), 'ADG-0001');
	await advance(10000);
	assert.deepEqual(logins(L), [ 'resume', 'poll' ], 'the code shown again was not asked about');
});

// A session, and beside it a sign-in in progress (a new code waiting).
function signedInPending() {
	return Object.assign(answer('session_signed_in'), { pending_action: 'device_pending' });
}

for (const [ name, session ] of [ [ 'signed in', signedInPending ], [ 'not signed in', () => answer('session_pending') ] ]) {
	test('a sign-in in progress on an account ' + name + ': Show code and Cancel sign-in on its row', async () => {
		const sessions = [ session(), name === 'signed in' ? answer('session_signed_in') : answer('session_signed_out') ];
		const r = await adguardPage({ session: sessions[0], rpc: {
			login: script({ cancel: [ 'cancel' ] }),
			session_state: () => sessions.length > 1 ? sessions.shift() : sessions[0]
		} });
		const { L, ctx } = r;
		const row = () => findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'adguard');
		if (name === 'signed in') {
			assert.match(ctx.accountStatus('adguard1').short, /^signed in, session until .+ · a new sign-in is waiting for its code$/);
			// What the sign-in waits for and what Sign out does are two
			// sentences apart, the one about Sign out on its own.
			const said = ctx.accountStatus('adguard1').explain;
			assert.ok(Array.isArray(said) && said.length === 2, JSON.stringify(said));
			assert.match(text(said[0]), /^A sign-in is waiting for its code/);
			assert.match(text(said[1]), /^Signing out stops this account's tunnels/);
		} else
			assert.match(text(row()), /sign-in in progress/);
		const btns = findAllClass(row(), 'cbi-button').filter((b) => b.tag === 'button').map(text);
		assert.deepEqual(btns.slice(0, 2), [ 'Show code', 'Cancel sign-in' ], JSON.stringify(btns));
		const cancel = findAllClass(row(), 'cbi-button').find((b) => b.attrs['data-bw-focus'] === 'status-cancel');
		const asked = L.rpcCalls.filter((c) => c.method === 'session_state').length;
		await cancel.attrs.click(EV);
		await settle();
		assert.deepEqual(logins(L), [ 'cancel' ]);
		assert.ok(L.rpcCalls.filter((c) => c.method === 'session_state').length > asked, 'the session was not asked again');
		assert.doesNotMatch(text(row()), /sign-in in progress|a new sign-in is waiting/);
		assert.equal(ctx._notices.filter((n) => n.kind === 'error').length, 0);
	});
}

test('the row\'s Cancel sign-in pressed twice before the router answers asks it once', async () => {
	const held = deferred();
	const { L, ctx } = await adguardPage({ session: signedInPending(), rpc: {
		login: script({ cancel: [ () => held.promise ] }),
		session_state: () => signedInPending()
	} });
	const press = () => ctx.accountStatus('adguard1').actions.find((a) => a.key === 'status-cancel').handler.call(ctx, EV);
	const one = press();
	const two = press();
	held.resolve(answer('cancel'));
	await one;
	await two;
	assert.deepEqual(logins(L), [ 'cancel' ]);
});

test('the row\'s Cancel sign-in drops the question the page still awaits: a late answer with another code is not drawn in a dialog opened after it', async () => {
	const poll = deferred();
	let cancelled = false;
	const { L, ctx } = await adguardPage({ session: 'session_pending', rpc: {
		session_state: () => answer(cancelled ? 'session_signed_out' : 'session_pending'),
		login: (aid, p) => {
			if (p.step === 'poll')
				return poll.promise;
			if (p.step === 'cancel') {
				cancelled = true;
				return answer('cancel');
			}
			return answer('start');
		}
	} });
	let signedIn = 0;
	ctx.afterLogin = () => { signedIn++; return Promise.resolve(); };
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
	ctx.showLoginModal('adguard1', '');
	await ctx.submitLogin();
	await settle();
	await advance(10000);
	assert.deepEqual(logins(L), [ 'start', 'poll' ]);
	closeOf(L).attrs.click(EV);
	await ctx.accountStatus('adguard1').actions.find((a) => a.key === 'status-cancel').handler.call(ctx, EV);
	ctx.showLoginModal('adguard1', '');
	await settle();
	const other = answer('poll_pending');
	other.next.data.user_code = 'ADG-0002';
	poll.resolve(other);
	await settle();
	assert.equal(findAllClass(ctx.loginBody, 'bw-adguard-code').length, 0, 'the cancelled sign-in\'s code was drawn');
	assert.equal(text(goOf(L)), 'Sign in with AdGuard');
	assert.equal(goOf(L).disabled, false);
	assert.equal(signedIn, 0);
	ctx.cancelLogin();
});

test('a Cancel the router refuses on the row is said, and the row stays as the router has it', async () => {
	const r = await adguardPage({ session: signedInPending(), rpc: {
		login: script({ cancel: [ () => ({ ok: false, error: 'the account is busy', code: 'busy' }) ] }),
		session_state: () => signedInPending()
	} });
	const { ctx } = r;
	const row = () => findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'adguard');
	await findAllClass(row(), 'cbi-button').find((b) => b.attrs['data-bw-focus'] === 'status-cancel').attrs.click(EV);
	await settle();
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && n.text === 'The sign-in could not be cancelled: the account is busy'), JSON.stringify(ctx._notices));
	assert.match(text(row()), /a new sign-in is waiting for its code/);
});

test('Show code with no sign-in left at the router says so, and the button asks for a new code', async () => {
	const { L, ctx } = await dialog({ resume: [ 'resume_none' ], start: [ 'start' ] }, 'resume', 'session_pending');
	await advance(0);
	assert.deepEqual(logins(L), [ 'resume' ]);
	assert.match(text(ctx.loginErr), /no sign-in is in progress/);
	await advance(5000);
	assert.equal(text(goOf(L)), 'Get a new code');
	await ctx.submitLogin();
	await settle();
	assert.deepEqual(logins(L), [ 'resume', 'start' ]);
});

test('nothing but the code reaches the page', async () => {
	const { L, ctx } = await started({ poll: [ 'poll_pending', 'poll_confirmed' ] });
	await advance(20000);
	const seen = JSON.stringify(L.rpcCalls.filter((c) => c.method === 'login').map((c) => c.args));
	assert.doesNotMatch(seen, /token|password|device_code/i, 'a payload carried more than a step');
	assert.doesNotMatch(text(ctx.loginBody), /dc-\d|at-\d/, 'a device code or a token was shown');
});

test('only an https sign-in page becomes a link; anything else is not offered', async () => {
	for (const [ uri, complete, href ] of [
		[ 'https://auth.adguard.io/device_code', 'javascript:alert(1)', 'https://auth.adguard.io/device_code' ],
		[ 'javascript:alert(1)', null, null ],
		[ 'http://auth.adguard.io/device_code', null, null ]
	]) {
		const start = () => {
			const res = answer('start');
			res.next.data.verification_uri = uri;
			if (complete == null)
				delete res.next.data.verification_uri_complete;
			else
				res.next.data.verification_uri_complete = complete;
			return res;
		};
		const { ctx } = await started({ start: [ start ] });
		const links = [];
		const walk = (n) => {
			if (!n || typeof n !== 'object')
				return;
			if (n.tag === 'a')
				links.push(n.attrs.href);
			(Array.isArray(n.children) ? n.children : [ n.children ]).forEach(walk);
		};
		walk(ctx.loginBody);
		assert.deepEqual(links, href ? [ href ] : [], uri + ' / ' + complete);
		assert.equal(text(findOneClass(ctx.loginBody, 'bw-adguard-code')), 'ADG-0001');
		mock.timers.reset();
	}
});

// ── one dialog, one chain of questions ────────────────────────────────────
// Every question on a timer, and every close the plugin asks for, belongs to
// the dialog it was started from: one closed since (and opened again, for
// the same account) can neither ask, nor close, nor go on asking.

function deferred() {
	let resolve, reject;
	const promise = new Promise((a, b) => { resolve = a; reject = b; });
	return { promise, resolve, reject };
}

const polls = (L) => logins(L).filter((s) => s === 'poll').length;

test('a sign-in cancelled with a question on the wire stays cancelled when the dialog is opened again', async () => {
	const held = deferred();
	const { L, ctx } = await started({ poll: [ () => held.promise ], cancel: [ 'cancel' ] });
	await advance(10000);
	assert.deepEqual(logins(L), [ 'start', 'poll' ]);
	await findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	assert.equal(lastModal(L).open, false);
	ctx.showLoginModal('adguard1', '');
	await settle();
	const shown = lastModal(L);
	held.resolve(answer('poll_pending'));
	await settle();
	await advance(600000);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'cancel' ], 'the cancelled sign-in asked the router again');
	assert.equal(shown.open, true);
	assert.equal(text(goOf(L)), 'Sign in with AdGuard');
});

test('a cancel answered after its dialog was closed and opened again leaves the new dialog open', async () => {
	const held = deferred();
	const { L, ctx } = await started({ cancel: [ () => held.promise ] });
	const pressed = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', '');
	await settle();
	const shown = lastModal(L);
	held.resolve(answer('cancel'));
	await pressed;
	await settle();
	assert.equal(shown.open, true, 'the old dialog\'s cancel closed the one opened since');
});

for (const [ how, end ] of [
	[ 'fails at the transport', (held) => held.reject(new Error('XHR request timed out')) ],
	[ 'says the code is still waiting', (held) => held.resolve(answer('poll_pending')) ]
]) {
	test('a code that runs out while a question is on the wire is not asked about again when that question ' + how, async () => {
		const held = deferred();
		let n = 0;
		const { L, ctx } = await started({
			start: [ () => {
				const res = answer('start');
				res.next.data.expires_at = Math.floor(Date.now() / 1000) + 11;
				return res;
			} ],
			poll: [ () => (++n === 1 ? held.promise : Promise.reject(new Error('XHR request timed out'))) ]
		});
		await advance(10000);
		assert.equal(polls(L), 1);
		await advance(2000);
		assert.match(text(findOneClass(ctx.loginBody, 'bw-adguard-left')), /The code has expired/);
		end(held);
		await settle();
		await advance(600000);
		assert.equal(polls(L), 1, 'the router was asked on a timer about a code past its expiry: ' + JSON.stringify(logins(L)));
		// The last question the expiry owed is the next press's, once.
		assert.equal(text(goOf(L)), 'Check now');
		await ctx.submitLogin();
		await settle();
		assert.equal(polls(L), 2);
		await advance(600000);
		assert.equal(polls(L), 2, 'asked again after the last question');
		assert.equal(text(goOf(L)), 'Get a new code');
		await ctx.submitLogin();
		await settle();
		assert.equal(logins(L).at(-1), 'start');
	});
}

test('a new code answered after the dialog was closed and opened again is shown there and asked about', async () => {
	const held = deferred();
	const { L, ctx } = await started({ poll: [ () => held.promise, 'poll_pending' ] });
	await advance(10000);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', '');
	await settle();
	const fresh = answer('poll_pending');
	fresh.next.data.user_code = 'ADG-0002';
	held.resolve(fresh);
	await settle();
	assert.equal(text(findOneClass(ctx.loginBody, 'bw-adguard-code')), 'ADG-0002');
	await advance(60000);
	assert.equal(polls(L), 7, 'the new code is not asked about every interval: ' + JSON.stringify(logins(L)));
});

for (const [ how, end ] of [
	[ 'refused', (held) => held.resolve({ ok: false, error: 'the account is busy', code: 'busy' }) ],
	[ 'unanswered', (held) => held.reject(new Error('XHR request timed out')) ]
]) {
	test('a cancel ' + how + ' after its dialog was closed is not said in the dialog opened since', async () => {
		const held = deferred();
		const r = await adguardPage({ session: 'session_pending',
			rpc: { login: script({ start: [ 'start' ], resume: [ 'resume' ], poll: [ 'poll_pending' ], cancel: [ () => held.promise ] }) } });
		r.ctx.afterLogin = () => Promise.resolve();
		mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
		const { L, ctx } = r;
		ctx.showLoginModal('adguard1', 'resume');
		await advance(0);
		const pressed = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
		closeOf(L).attrs.click(EV);
		ctx.showLoginModal('adguard1', 'resume');
		await advance(0);
		assert.equal(text(findOneClass(ctx.loginBody, 'bw-adguard-code')), 'ADG-0001');
		end(held);
		await pressed;
		await settle();
		assert.match(text(ctx.loginBody), /Waiting for confirmation/);
		assert.doesNotMatch(text(ctx.loginBody), /could not be cancelled/);
	});
}

test('an interval answered to Check now moves the next question on the timer', async () => {
	const held = deferred();
	const { L, ctx } = await started({ poll: [ () => held.promise, 'poll_slow_down', 'poll_pending' ] });
	await advance(10000);
	await advance(2000);
	held.resolve(answer('poll_pending'));
	await settle();
	await advance(8000);
	await ctx.submitLogin();
	await settle();
	assert.equal(polls(L), 2);
	await advance(14000);
	assert.equal(polls(L), 2, 'the timer asked sooner than the 15 s the router answered to Check now');
	await advance(1000);
	assert.equal(polls(L), 3);
});

test('Show code opened while a question is still on the wire asks for the code once that question is answered', async () => {
	const held = deferred();
	let n = 0;
	const r = await adguardPage({ session: 'session_pending',
		rpc: { login: script({ resume: [ 'resume' ], poll: [ () => (++n === 1 ? held.promise : answer('poll_pending')) ] }) } });
	r.ctx.afterLogin = () => Promise.resolve();
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
	const { L, ctx } = r;
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	await advance(10000);
	assert.deepEqual(logins(L), [ 'resume', 'poll' ]);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	held.resolve(answer('poll_pending'));
	await settle();
	await advance(1000);
	assert.equal(text(findOneClass(ctx.loginBody, 'bw-adguard-code')), 'ADG-0001');
	assert.deepEqual(logins(L), [ 'resume', 'poll', 'resume' ]);
	await advance(60000);
	assert.equal(polls(L), 7, 'the code shown again is not asked about every interval: ' + JSON.stringify(logins(L)));
});

// ── answers that belong to a dialog closed since ──────────────────────────

// The page with a sign-in in progress, the clock mocked from here on, and
// Show code's dialog not yet open.
async function pending(steps) {
	const r = await adguardPage({ session: 'session_pending', rpc: { login: script(steps) } });
	r.ctx.afterLogin = () => Promise.resolve();
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
	return r;
}

test('a refusal to the code asked by a dialog closed since never starts a new sign-in in the one opened again', async () => {
	const held = deferred();
	const { L, ctx } = await pending({ resume: [ () => held.promise, 'resume' ], start: [ 'start' ], poll: [ 'poll_pending' ] });
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	assert.deepEqual(logins(L), [ 'resume' ]);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	held.resolve(answer('resume_none'));
	await settle();
	await advance(30000);
	assert.ok(!logins(L).includes('start'), 'a sign-in was started without a press: ' + JSON.stringify(logins(L)));
	// The dialog opened again asks for its own code once the wire is free.
	assert.deepEqual(logins(L).slice(0, 2), [ 'resume', 'resume' ]);
	assert.equal(text(findOneClass(ctx.loginBody, 'bw-adguard-code')), 'ADG-0001');
});

test('the dialog drawn again while a question is on the wire keeps one chain of questions', async () => {
	const held = deferred();
	let n = 0;
	const { L, ctx } = await started({ poll: [ () => (++n === 1 ? held.promise : answer('poll_pending')) ] });
	await advance(10000);
	ctx.renderLoginBody();
	await advance(3000);
	held.resolve(answer('poll_pending'));
	await settle();
	await advance(60000);
	assert.equal(polls(L), 7, 'not one question every interval: ' + JSON.stringify(logins(L)));
});

test('a refusal to Show code waits for Get a new code: nothing is started by itself', async () => {
	const { L } = await dialog({ resume: [ 'resume_none' ], start: [ 'start' ] }, 'resume', 'session_pending');
	await advance(0);
	await advance(600000);
	assert.deepEqual(logins(L), [ 'resume' ]);
	assert.equal(text(goOf(L)), 'Get a new code');
});

test('an answer to a question asked before Cancel sign-in is not shown in a dialog opened after it', async () => {
	const held = deferred();
	const { L, ctx } = await started({ poll: [ () => held.promise, 'poll_pending' ], cancel: [ 'cancel' ] });
	await advance(10000);
	await findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	ctx.showLoginModal('adguard1', '');
	await settle();
	const other = answer('poll_pending');
	other.next.data.user_code = 'ADG-0002';
	other.next.data.verification_uri_complete = other.next.data.verification_uri_complete.replace('ADG-0001', 'ADG-0002');
	held.resolve(other);
	await settle();
	await advance(60000);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'cancel' ]);
	assert.equal(findAllClass(ctx.loginBody, 'bw-adguard-code').length, 0, 'the cancelled sign-in\'s code was shown');
	assert.equal(text(goOf(L)), 'Sign in with AdGuard');
});

test('Show code waiting for a question still on the wire gives up once the code it is for has expired', async () => {
	const held = deferred();
	const { L, ctx } = await pending({
		resume: [ () => {
			const res = answer('resume');
			res.next.data.expires_at = Math.floor(Date.now() / 1000) + 11;
			return res;
		} ],
		poll: [ () => held.promise ],
		start: [ 'start' ]
	});
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	await advance(10000);
	assert.deepEqual(logins(L), [ 'resume', 'poll' ]);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	await advance(20000);
	held.reject(new Error('XHR request timed out'));
	await settle();
	await advance(30000);
	assert.deepEqual(logins(L), [ 'resume', 'poll' ], 'the code was asked for after it had expired');
	assert.match(text(ctx.loginBody), /The code has expired/);
	assert.equal(text(goOf(L)), 'Get a new code');
	await ctx.submitLogin();
	await settle();
	assert.equal(logins(L).at(-1), 'start');
});

test('a question due when the code expires is not asked on the timer: the one last question is', async () => {
	const held = deferred();
	let expiry;
	const sent = [];
	const { L, ctx } = await pending({
		resume: [ () => {
			const res = answer('resume');
			expiry = res.next.data.expires_at = Math.floor(Date.now() / 1000) + 10;
			return res;
		} ],
		poll: [ () => { sent.push(Date.now() / 1000); return sent.length === 1 ? held.promise : answer('poll_past_expiry'); } ],
		start: [ 'start' ]
	});
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	await advance(10000);
	assert.equal(sent.length, 1);
	held.reject(new Error('XHR request timed out'));
	await settle();
	await advance(6000);
	await ctx.submitLogin();
	await settle();
	assert.equal(sent.filter((t) => t >= expiry).length, 1, 'more than one question after the expiry: ' + JSON.stringify(logins(L)));
	assert.equal(logins(L).at(-1), 'start');
});

// ── Cancel sign-in on the wire ───────────────────────────────────────────

// A start the user presses while Cancel sign-in is still on the wire, still
// unanswered or already answered when the cancel's answer comes.
for (const answered of [ false, true ]) {
	test('while Cancel sign-in is on the wire the button is out of reach: no new code is asked for (' +
		(answered ? 'the cancel answered' : 'the cancel still unanswered') + ')', async () => {
		const held = deferred();
		const { L, ctx } = await started({ poll: [ 'poll_pending' ], cancel: [ () => held.promise ], start: [ 'start' ] });
		const pressed = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
		await settle();
		assert.equal(goOf(L).disabled, true, 'the button is usable while the sign-in is being cancelled');
		await goOf(L).attrs.click(EV);
		await ctx.submitLogin();
		await settle();
		assert.deepEqual(logins(L), [ 'start', 'cancel' ], 'a new sign-in was started under the cancel');
		if (answered) {
			held.resolve(answer('cancel'));
			await pressed;
			await settle();
			assert.equal(lastModal(L).open, false);
		}
		await advance(60000);
		assert.deepEqual(logins(L), [ 'start', 'cancel' ]);
		if (!answered)
			held.resolve(answer('cancel'));
	});
}

test('a cancel the router refuses gives the button back, and it asks for a new code', async () => {
	const held = deferred();
	const { L, ctx } = await started({ cancel: [ () => held.promise ], start: [ 'start' ] });
	const pressed = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	assert.equal(goOf(L).disabled, true);
	held.resolve({ ok: false, error: 'the account is busy', code: 'busy' });
	await pressed;
	await settle();
	assert.equal(goOf(L).disabled, false);
	assert.equal(text(goOf(L)), 'Get a new code');
	await ctx.submitLogin();
	await settle();
	assert.deepEqual(logins(L), [ 'start', 'cancel', 'start' ]);
});

test('a question answered while Cancel sign-in is on the wire does not give the button back', async () => {
	const poll = deferred();
	const cancel = deferred();
	const { L, ctx } = await started({ poll: [ () => poll.promise ], cancel: [ () => cancel.promise ] });
	await advance(10000);
	const pressed = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	poll.resolve(answer('poll_pending'));
	await settle();
	assert.equal(goOf(L).disabled, true, 'the question\'s answer made the button usable under the cancel');
	cancel.resolve(answer('cancel'));
	await pressed;
	await settle();
	assert.equal(lastModal(L).open, false);
	assert.deepEqual(logins(L), [ 'start', 'poll', 'cancel' ]);
});

test('a cancel answered after Close and reopen retires the question it was sent over, and frees the dialog opened since', async () => {
	const poll = deferred();
	const cancel = deferred();
	const { L, ctx } = await started({ poll: [ () => poll.promise ], cancel: [ () => cancel.promise ], start: [ 'start' ] });
	await advance(10000);
	const pressed = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', '');
	await settle();
	const shown = lastModal(L);
	assert.equal(goOf(L).disabled, true, 'the question still on the wire');
	cancel.resolve(answer('cancel'));
	await pressed;
	await settle();
	assert.equal(shown.open, true);
	assert.equal(ctx.loginRec('adguard1').inFlight, 0, 'the question the cancel was sent over is still awaited');
	assert.equal(goOf(L).disabled, false, 'the dialog opened since still waits for the retired question');
	assert.equal(text(goOf(L)), 'Sign in with AdGuard');
	const other = answer('poll_pending');
	other.next.data.user_code = 'ADG-0002';
	poll.resolve(other);
	await settle();
	assert.equal(findAllClass(ctx.loginBody, 'bw-adguard-code').length, 0);
	await ctx.submitLogin();
	await settle();
	assert.deepEqual(logins(L), [ 'start', 'poll', 'cancel', 'start' ]);
});

test('two cancels: the older one answered first does not free the dialog the newer one holds', async () => {
	const first = deferred();
	const second = deferred();
	const poll = deferred();
	let cancels = 0;
	const { L, ctx } = await started({ cancel: [ () => (++cancels === 1 ? first.promise : second.promise) ], poll: [ () => poll.promise ], start: [ 'start' ] });
	const one = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	closeOf(L).attrs.click(EV);
	ctx.showLoginModal('adguard1', '');
	await settle();
	await ctx.submitLogin();
	await settle();
	await advance(10000);
	const two = findOneClass(ctx.loginBody, 'bw-adguard-cancel').attrs.click(EV);
	await settle();
	first.resolve(answer('cancel'));
	await one;
	poll.resolve(answer('poll_pending'));
	await settle();
	assert.equal(goOf(L).disabled, true, 'the older cancel\'s answer freed the dialog the newer cancel holds');
	await ctx.submitLogin();
	assert.deepEqual(logins(L), [ 'start', 'cancel', 'start', 'poll', 'cancel' ]);
	second.resolve(answer('cancel'));
	await two;
	await settle();
	assert.equal(lastModal(L).open, false);
});

test('a question due exactly when the code expires is not asked on the timer, on a whole-second clock', async () => {
	const held = deferred();
	let expiry;
	const sent = [];
	const r = await adguardPage({ session: 'session_pending', rpc: { login: script({
		resume: [ () => {
			const res = answer('resume');
			expiry = res.next.data.expires_at = Math.floor(Date.now() / 1000) + 10;
			return res;
		} ],
		poll: [ () => { sent.push(Date.now() / 1000); return sent.length === 1 ? held.promise : answer('poll_past_expiry'); } ],
		start: [ 'start' ]
	}) } });
	const { L, ctx } = r;
	ctx.afterLogin = () => Promise.resolve();
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Math.floor(Date.now() / 1000) * 1000 });
	ctx.showLoginModal('adguard1', 'resume');
	await advance(0);
	await advance(10000);
	assert.equal(sent.length, 1);
	held.reject(new Error('XHR request timed out'));
	await settle();
	await advance(6000);
	await ctx.submitLogin();
	await settle();
	assert.equal(sent.filter((t) => t >= expiry).length, 1, 'more than one question at or after the expiry: ' + JSON.stringify(logins(L)));
	assert.equal(logins(L).at(-1), 'start');
});

for (const how of [ 'refused', 'rejected' ])
	test('the row\'s Cancel sign-in that fails (' + how + ') is said once, and a later press asks the router again', async () => {
		let n = 0;
		const { L, ctx } = await adguardPage({ session: signedInPending(), rpc: {
			session_state: () => signedInPending(),
			login: (aid, p) => {
				if (p.step !== 'cancel')
					return answer('start');
				n++;
				if (n === 1)
					return (how === 'refused') ? { ok: false, code: 'network', error: 'the service did not answer' } : Promise.reject(new Error('ubus down'));
				return answer('cancel');
			}
		} });
		const press = () => ctx.accountStatus('adguard1').actions.find((a) => a.key === 'status-cancel').handler.call(ctx, EV);
		await press();
		assert.equal(ctx._notices.filter((x) => /could not be cancelled/.test(x.text)).length, 1, JSON.stringify(ctx._notices));
		await press();
		assert.deepEqual(logins(L), [ 'cancel', 'cancel' ]);
	});

test('the row\'s Cancel sign-in with the dialog open on a start still on the wire gives the dialog back at once', async () => {
	const fresh = deferred();
	const { L, ctx } = await adguardPage({ session: 'session_pending', rpc: {
		login: (aid, p) => p.step === 'cancel' ? answer('cancel') : p.step === 'start' ? fresh.promise : answer('poll_pending')
	} });
	ctx.afterLogin = () => Promise.resolve();
	mock.timers.enable({ apis: [ 'setTimeout', 'Date' ], now: Date.now() });
	ctx.showLoginModal('adguard1', '');
	const starting = ctx.submitLogin();
	await settle();
	await ctx.accountStatus('adguard1').actions.find((a) => a.key === 'status-cancel').handler.call(ctx, EV);
	const busy = goOf(L).disabled;
	const other = answer('start');
	other.next.data.user_code = 'ADG-0002';
	fresh.resolve(other);
	await starting;
	await settle();
	assert.equal(busy, false, 'the dialog stayed busy after the row\'s Cancel dropped what it awaited');
	assert.equal(findAllClass(ctx.loginBody, 'bw-adguard-code').length, 0, 'the start the row\'s Cancel dropped drew its code');
	ctx.cancelLogin();
});

test('a sign-in in progress beside a session about to end: what the sign-in waits for first, the session\'s end after it', async () => {
	const sess = () => Object.assign(signedInPending(), { expires_at: Math.floor(Date.now() / 1000) + 86400 });
	const { ctx } = await adguardPage({ session: sess(), rpc: { session_state: sess } });
	const blocks = ctx.accountStatus('adguard1').explain.map((b) => text(b));
	assert.match(blocks[0], /^A sign-in is waiting for its code/, JSON.stringify(blocks));
	assert.match(blocks[1], /^The session ends on/, JSON.stringify(blocks));
});
