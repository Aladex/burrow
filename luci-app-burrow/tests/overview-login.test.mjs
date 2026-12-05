// SPDX-License-Identifier: MIT
// What the sign-in dialog does to its Continue button, executed against the
// real overview.js with a made-up provider (fixtures.mjs): a token step, and
// a code step when the service answers `next`. The page owns the dialog and
// the attempt bookkeeping, the plugin owns the form and the steps, so every
// provider's sign-in is paced alike; the provider's own steps are tested
// with its package (providers/<id>/tests/luci).
//
// Why this suite exists: the button used to stay enabled and unchanged while
// a sign-in was in flight. A sign-in takes seconds, so the user pressed it
// again, saw nothing again, and pressed again, and after a failure every
// press was a real new attempt. That burst is what a provider's anti-abuse
// answers by temporarily limiting the account, which then reaches the user as
// an error about their account rather than about the button. Feedback and a
// pause are therefore correctness here, not decoration.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findOneClass, findAllClass, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

// The sign-in is an account's: the made-up provider's one account.
const PID = F.AID;
const EV = { preventDefault: () => {}, stopPropagation: () => {} };

const press = (btn) => btn.attrs.click(EV);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const spinners = (btn) => findAllClass(btn, 'spinning').length;
const lastModal = (view) => view.modals[view.modals.length - 1];
const goOf = (modal) => findOneClass(modal.children, 'bw-login-go');
const cancelOf = (modal) => findOneClass(modal.children, 'bw-login-cancel');
const loginCalls = (view) => view.rpcCalls.filter((c) => c.method === 'login').length;

function deferred() {
	let settle, fail;
	const promise = new Promise((res, rej) => { settle = res; fail = rej; });
	return { promise, resolve: settle, reject: fail };
}

// A view context with the made-up provider installed, the plugin object of
// its account reachable as ctx.accountPlugin(PID), and the sign-in's follow-up work stubbed out.
function makeLogin(rpc, pause) {
	const view = loadView({ rpc: rpc || {} });
	const ctx = F.ctxWith(view.spec);
	ctx.LOGIN_RETRY_PAUSE_MS = pause == null ? 25 : pause;
	ctx.afterLogin = () => Promise.resolve();
	return { view, ctx, plugin: ctx.accountPlugin(PID) };
}

// Open the dialog with the plugin's step replaced by a spy, so a test drives
// the button without standing up the steps. Each press records the attempt
// number it runs under and a way to end it with any outcome the plugin can
// give.
function openLogin(opts) {
	opts = opts || {};
	const { view, ctx, plugin } = makeLogin({}, opts.pause);
	const attempts = [];
	plugin.submitLogin = function () {
		const d = deferred();
		attempts.push({
			attempt: ctx.loginRec(PID).inFlight,
			// Ends this attempt with a refusal, and lets the page act on it.
			fail: (msg) => { d.resolve({ error: msg }); return sleep(0); },
			resolve: (out) => { d.resolve(out); return sleep(0); }
		});
		return d.promise;
	};
	ctx.showLoginModal(PID, opts.step || '');
	const modal = lastModal(view);
	return { view, ctx, plugin, modal, attempts, btn: goOf(modal) };
}

test('the sign-in modal builds a Continue button that starts usable', () => {
	const { btn } = openLogin();
	assert.ok(btn, 'the modal renders no identifiable Continue button');
	assert.ok(!btn.disabled, 'the button starts disabled');
	assert.match(text(btn), /Continue/);
	assert.equal(spinners(btn), 0, 'an idle button already shows a spinner');
});

test('the dialog is titled with the provider the sign-in is for', () => {
	const { modal } = openLogin();
	assert.equal(modal.title, 'Sign in to Acme VPN');
});

test('pressing Continue disables the button and shows a spinner', () => {
	const { btn, attempts } = openLogin();
	press(btn);
	assert.equal(attempts.length, 1);
	assert.ok(btn.disabled, 'the button stays pressable while the sign-in runs');
	assert.equal(spinners(btn), 1, 'nothing indicates that work is in progress');
	assert.doesNotMatch(text(btn), /Continue/,
		'the label still invites another press');
});

test('further presses while the sign-in is in flight start nothing', () => {
	const { btn, attempts } = openLogin();
	press(btn);
	press(btn);
	press(btn);
	assert.equal(attempts.length, 1, 'a second press started another attempt');
});

test('a successful sign-in restores the button', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: true } });
	ctx.showLoginModal(PID, 'code');
	const btn = goOf(lastModal(view));
	plugin.codeEl.value = '123456';
	press(btn);
	assert.ok(btn.disabled, 'the button is not disabled during the code step');
	await sleep(5);
	assert.ok(!btn.disabled, 'the button stays disabled after a successful sign-in');
	assert.match(text(btn), /Continue/);
	assert.equal(spinners(btn), 0);
});

test('a failed attempt keeps the button out of reach for a visible pause', async () => {
	const { btn, attempts } = openLogin({ pause: 400 });
	press(btn);
	await attempts[0].fail('Incorrect login credentials. Please try again.');
	assert.ok(btn.disabled, 'the button is usable again the instant the attempt failed');
	assert.equal(spinners(btn), 0, 'a pause is not work in progress');
	assert.doesNotMatch(text(btn), /Continue/,
		'the pause is invisible: the button still reads Continue');
	assert.match(text(btn), /[0-9]/,
		'the user is not told how long the pause lasts');
	press(btn);
	assert.equal(attempts.length, 1, 'a press during the pause started a new attempt');
});

test('the button comes back by itself once the pause is over', async () => {
	const { btn, attempts } = openLogin({ pause: 25 });
	press(btn);
	await attempts[0].fail('Incorrect login credentials. Please try again.');
	await sleep(120);
	assert.ok(!btn.disabled, 'the button never came back');
	assert.match(text(btn), /Continue/);
	press(btn);
	assert.equal(attempts.length, 2, 'the button is dead after the pause');
});

test('the failure message itself still reaches the user', async () => {
	const { ctx, attempts, btn } = openLogin();
	press(btn);
	await attempts[0].fail('Our systems detected unusual activity targeting your account.');
	assert.match(text(ctx.loginErr), /unusual activity/);
});

test('a refusal that never left the browser costs no pause', async () => {
	const { view, ctx } = makeLogin({}, 400);
	ctx.showLoginModal(PID, 'code');
	const btn = goOf(lastModal(view));
	// The made-up plugin refuses an empty field locally.
	press(btn);
	await sleep(5);
	// Nothing was sent, so there is no attempt to be paced: the user has to
	// be able to fix the typo at once.
	assert.equal(loginCalls(view), 0);
	assert.ok(!btn.disabled, 'a local typo locked the button');
	assert.match(text(btn), /Continue/);
	assert.match(text(ctx.loginErr), /Enter it first/);
});

test('a provider wait longer than the pause extends it', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: false, error: 'Too many requests.',
		code: 'rate_limited', retry_after: 30 } }, 25);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	plugin.tokenEl.value = 'tok';
	press(btn);
	await sleep(10);
	const left = ctx.loginRec(PID).cooldownUntil - Date.now();
	assert.ok(left > 25000, 'the provider asked for 30 s and the button came back after the default pause');
	assert.match(text(btn), /Try again in (29|30)s/);
	await sleep(60);
	assert.ok(btn.disabled, 'the pause ended before the wait the provider asked for');
	ctx.loginRec(PID).cooldownUntil = 0;
	clearTimeout(ctx.loginCooldownTimer);
});

test('a provider wait shorter than the pause does not shorten it', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: false, error: 'Too many requests.',
		code: 'rate_limited', retry_after: 1 } }, 5000);
	ctx.showLoginModal(PID, '');
	plugin.tokenEl.value = 'tok';
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.ok(ctx.loginRec(PID).cooldownUntil - Date.now() > 3000);
	ctx.loginRec(PID).cooldownUntil = 0;
	clearTimeout(ctx.loginCooldownTimer);
});

test('a provider wait is capped at an hour', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: false, error: 'Too many requests.',
		code: 'rate_limited', retry_after: 10 * 86400 } }, 25);
	ctx.showLoginModal(PID, '');
	plugin.tokenEl.value = 'tok';
	press(goOf(lastModal(view)));
	await sleep(10);
	const left = ctx.loginRec(PID).cooldownUntil - Date.now();
	assert.ok(left <= 3600 * 1000 && left > 3500 * 1000, 'the wait was not capped at an hour');
	ctx.loginRec(PID).cooldownUntil = 0;
	clearTimeout(ctx.loginCooldownTimer);
});

test('a first step that succeeds restores the button and closes the dialog', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: true } });
	let after = null;
	ctx.afterLogin = (pid) => { after = pid; return Promise.resolve(); };
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	plugin.tokenEl.value = 'tok';
	await ctx.submitLogin();
	assert.ok(!btn.disabled, 'the button is left disabled after a successful sign-in');
	assert.match(text(btn), /Continue/);
	assert.equal(spinners(btn), 0, 'the spinner outlives the sign-in');
	assert.equal(lastModal(view).open, false);
	assert.equal(after, PID, 'the follow-up work ran for another provider');
});

test('a first step that needs a code hands a usable button to the code step', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: false, next: { step: 'code', data: { hint: 'h' } } } });
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	plugin.tokenEl.value = 'tok';
	press(btn);
	assert.ok(btn.disabled, 'the button was never taken away');
	await sleep(10);
	assert.equal(ctx.loginRec(PID).step, 'code');
	assert.deepEqual(ctx.loginRec(PID).data, { hint: 'h' }, 'the step data was not handed to the plugin');
	assert.ok(!btn.disabled, 'the code step starts with a dead button');
	assert.match(text(btn), /Continue/);
	assert.ok(findOneClass(ctx.loginBody, 'acme-code'), 'the code form was not drawn');
});

test('a first step the provider refuses lands in the pause, not back on Continue', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: false,
		error: 'Incorrect login credentials. Please try again. (Code 8002, HTTP 422)', code: 'bad_credentials' } }, 400);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	plugin.tokenEl.value = 'tok';
	press(btn);
	await sleep(10);
	assert.match(text(ctx.loginErr), /Code 8002/,
		"the provider's own message did not reach the user");
	assert.ok(btn.disabled, 'a refused sign-in leaves the button ready for another');
});

// ── the modal is a window onto the sign-in, not the sign-in itself ───────
//
// Closing it used to reset everything: opening the dialog cleared the
// cooldown timer and forced the button back to 'ready', and Cancel merely hid
// the dialog. So both protections were one Cancel away from gone. The
// in-flight request and the cooldown deadline belong to the sign-in and have
// to outlive the window.

test('closing and reopening does not release an in-flight sign-in', () => {
	const { view, ctx, btn, attempts } = openLogin({ pause: 400 });
	press(btn);
	assert.equal(attempts.length, 1);

	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	const again = goOf(lastModal(view));
	assert.ok(again.disabled, 'the reopened modal offers a usable button while a sign-in is still running');
	assert.equal(spinners(again), 1, 'the reopened modal does not show the sign-in in progress');
	press(again);
	assert.equal(attempts.length, 1, 'close/reopen bought the user a second real attempt');
});

test('closing and reopening does not clear the pause', async () => {
	const { view, ctx, btn, attempts } = openLogin({ pause: 2000 });
	press(btn);
	await attempts[0].fail('Incorrect login credentials. Please try again.');

	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	const again = goOf(lastModal(view));
	assert.ok(again.disabled, 'reopening handed back a usable button mid-pause');
	assert.match(text(again), /[0-9]/, 'the reopened modal does not show the remaining pause');
	press(again);
	assert.equal(attempts.length, 1, 'close/reopen bought the user a second real attempt');
	ctx.loginRec(PID).cooldownUntil = 0;
	clearTimeout(ctx.loginCooldownTimer);
});

test('a pause that survived a reopen still ends by itself', async () => {
	const { view, ctx, btn, attempts } = openLogin({ pause: 60 });
	press(btn);
	await attempts[0].fail('Incorrect login credentials. Please try again.');
	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	const again = goOf(lastModal(view));
	await sleep(200);
	assert.ok(!again.disabled, 'the pause outlived its deadline and never released the button');
	press(again);
	assert.equal(attempts.length, 2);
});

test('a reopened modal is usable again once nothing is pending', () => {
	const { view, ctx, attempts } = openLogin({ pause: 400 });
	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	assert.ok(!btn.disabled, 'a fresh modal opens with a dead button');
	assert.match(text(btn), /Continue/);
	press(btn);
	assert.equal(attempts.length, 1);
});

test('a late resolution from an abandoned attempt does not touch the current one', async () => {
	const { ctx, btn, attempts } = openLogin({ pause: 40 });
	press(btn);
	await attempts[0].fail('Incorrect login credentials. Please try again.');
	await sleep(160);
	press(btn);
	assert.equal(attempts.length, 2, 'the second attempt never started');
	assert.ok(btn.disabled, 'the second attempt is not showing as in flight');
	// The first attempt's refusal arrives again, late: a duplicate settle,
	// a catch after a then. It speaks for an attempt the page has moved past.
	ctx.failLogin(PID, attempts[0].attempt, 'Incorrect login credentials. Please try again.');
	assert.ok(btn.disabled,
		'a stale resolution took the running attempt out of its in-flight state');
	assert.equal(spinners(btn), 1, 'a stale resolution replaced the running spinner');
});

test('a sign-in that succeeded leaves the next modal usable', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: true } }, 400);
	ctx.showLoginModal(PID, 'code');
	plugin.codeEl.value = '123456';
	press(goOf(lastModal(view)));
	await sleep(10);
	// Reopening after a finished sign-in must not find the old attempt still
	// marked as on the wire.
	ctx.showLoginModal(PID, '');
	const again = goOf(lastModal(view));
	assert.ok(!again.disabled, 'a finished sign-in left the next modal blocked');
	assert.match(text(again), /Continue/);
});

test('work after a successful sign-in cannot open a pause the sign-in never earned', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: true } }, 60000);
	// The sign-in itself worked; what follows it (the server list, the
	// account limits) did not. That must not read as a failed sign-in.
	ctx.afterLogin = () => Promise.reject(new Error('locations unavailable'));
	ctx.showLoginModal(PID, 'code');
	const btn = goOf(lastModal(view));
	plugin.codeEl.value = '123456';
	press(btn);
	await sleep(10);
	assert.ok(!btn.disabled,
		'a failure after the sign-in put the Continue button into a retry pause');
	assert.match(text(btn), /Continue/);
	// And it is reported, rather than becoming an unhandled rejection with an
	// empty server list and no explanation.
	const said = (ctx._notices || []).map((n) => n.text).join(' ');
	assert.match(said, /locations unavailable/,
		'the user is signed in with no server list and was told nothing');
});

test('the same is true of the first step', async () => {
	const { view, ctx, plugin } = makeLogin({ login: { ok: true } }, 60000);
	ctx.afterLogin = () => Promise.reject(new Error('locations unavailable'));
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	plugin.tokenEl.value = 'tok';
	press(btn);
	await sleep(10);
	assert.ok(!btn.disabled,
		'a failure after the sign-in put the Continue button into a retry pause');
	assert.match((ctx._notices || []).map((n) => n.text).join(' '), /locations unavailable/);
});

// settleLogin()'s staleness check, tested as the contract it is. It is the
// same invariant failLogin() enforces (driven above), and it is what keeps
// that true if a caller grows a second settle.
test('settleLogin refuses to speak for an attempt that is not on the wire', () => {
	const { ctx, btn } = openLogin();
	press(btn);
	const current = ctx.loginRec(PID).inFlight;
	assert.ok(current > 0);

	assert.equal(ctx.settleLogin(PID, current - 1), false, 'an older attempt was allowed to settle');
	assert.equal(ctx.loginRec(PID).inFlight, current, 'an older attempt cleared the in-flight marker');
	assert.ok(btn.disabled, 'an older attempt handed the button back');

	assert.equal(ctx.settleLogin(PID, current), true, 'the running attempt could not settle');
	assert.equal(ctx.loginRec(PID).inFlight, 0);
	assert.equal(ctx.settleLogin(PID, current), false, 'the same attempt settled twice');
});

test('the sign-in of one provider is not settled by another provider\'s attempt number', () => {
	const { ctx, btn } = openLogin();
	press(btn);
	const current = ctx.loginRec(PID).inFlight;
	assert.equal(ctx.settleLogin('other', current), false);
	assert.equal(ctx.loginRec(PID).inFlight, current);
	assert.ok(btn.disabled);
});

// ── liveness: every attempt that starts must end ─────────────────────────
//
// submitLogin() is the only place that marks an attempt in flight, and
// resumeLoginState() faithfully restores that state when the dialog reopens.
// Together those make an unsettled attempt permanent: Continue stays disabled
// reading "Signing in…", and reopening reproduces the dead button. So the
// property under test is: for every terminal outcome, on every step, through
// any dialog lifecycle, the sign-in comes back and a press really starts
// another attempt.

const FAILING_OUTCOMES = [
	{ name: 'the RPC rejects', answer: () => Promise.reject(new Error('XHR request failed')) },
	{ name: 'the RPC answers with an error', answer: { ok: false, error: 'Incorrect login credentials.' } },
	{ name: 'the RPC answers with nothing', answer: undefined }
];

const LIFECYCLES = [
	{ name: 'with the modal left open', reopen: 0 },
	{ name: 'after closing and reopening it', reopen: 1 },
	{ name: 'after closing and reopening it twice', reopen: 2 }
];

const STEPS = [
	{ name: 'code', step: 'code' },
	{ name: 'first', step: '' }
];

const PAUSE = 40;

// Fill whatever the current step asks for. A reopen rebuilds the inputs
// empty, so this runs before every press.
function fillStep(ctx, step) {
	const plugin = ctx.accountPlugin(PID);
	if (step === 'code')
		plugin.codeEl.value = '123456';
	else
		plugin.tokenEl.value = 'tok';
}

async function assertSignInIsUsableAgain(ctx, view, step, label) {
	await sleep(PAUSE * 4);
	const btn = goOf(lastModal(view));
	assert.equal(ctx.loginRec(PID).inFlight, 0, label + ': the attempt is still marked in flight');
	assert.equal(ctx.loginBusy, false, label + ': the sign-in still counts as busy');
	assert.ok(!btn.disabled, label + ': Continue is still disabled');
	assert.equal(spinners(btn), 0, label + ': the spinner never went away');
	assert.match(text(btn), /Continue/, label + ': the button never went back to Continue');

	const before = loginCalls(view);
	fillStep(ctx, step);
	press(btn);
	await sleep(10);
	assert.equal(loginCalls(view), before + 1,
		label + ': the button looks alive but a press starts nothing');
}

for (const st of STEPS) {
	for (const outcome of FAILING_OUTCOMES) {
		for (const cycle of LIFECYCLES) {
			test(`the ${st.name} step recovers when ${outcome.name}, ${cycle.name}`, async () => {
				const { view, ctx } = makeLogin({ login: outcome.answer }, PAUSE);
				ctx.showLoginModal(PID, st.step);
				fillStep(ctx, st.step);
				press(goOf(lastModal(view)));
				await sleep(10);
				for (let i = 0; i < cycle.reopen; i++) {
					cancelOf(lastModal(view)).attrs.click(EV);
					ctx.showLoginModal(PID, st.step);
				}
				await assertSignInIsUsableAgain(ctx, view, st.step,
					`${outcome.name}, ${cycle.name}`);
			});
		}
	}
}

test('a rejected code RPC says what went wrong', async () => {
	const { view, ctx } = makeLogin({ login: () => Promise.reject(new Error('XHR request failed')) }, PAUSE);
	ctx.showLoginModal(PID, 'code');
	fillStep(ctx, 'code');
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.match(text(ctx.loginErr), /XHR request failed/,
		'the sign-in died silently: the user is told nothing at all');
});

// The remaining ways a step can end without settling. submitLogin() is what
// guarantees the attempt ends, so the guarantee must hold for a plugin step
// that misbehaves rather than rely on every plugin to remember.
test('a step that throws on its way to a promise still settles the attempt', async () => {
	const { view, ctx, plugin } = makeLogin({}, PAUSE);
	plugin.submitLogin = function () { throw new TypeError('codeEl is null'); };
	ctx.showLoginModal(PID, 'code');
	press(goOf(lastModal(view)));
	await sleep(PAUSE * 4);
	assert.equal(ctx.loginRec(PID).inFlight, 0, 'a synchronous throw wedged the sign-in');
	assert.ok(!goOf(lastModal(view)).disabled);
	assert.match(text(ctx.loginErr), /codeEl is null/);
});

test('a step that resolves without settling still settles the attempt', async () => {
	const { view, ctx, plugin } = makeLogin({}, PAUSE);
	plugin.submitLogin = function () { return Promise.resolve(); };
	ctx.showLoginModal(PID, 'code');
	press(goOf(lastModal(view)));
	await sleep(PAUSE * 4);
	assert.equal(ctx.loginRec(PID).inFlight, 0, 'a step that forgot to settle wedged the sign-in');
	assert.ok(!goOf(lastModal(view)).disabled);
	assert.notEqual(text(ctx.loginErr), '',
		'the sign-in silently gave up and said nothing');
});

test('a step that answers an outcome the page does not know still settles the attempt', async () => {
	const { view, ctx, plugin } = makeLogin({}, PAUSE);
	plugin.submitLogin = function () { return Promise.resolve({ maybe: true }); };
	ctx.showLoginModal(PID, 'code');
	press(goOf(lastModal(view)));
	await sleep(PAUSE * 4);
	assert.equal(ctx.loginRec(PID).inFlight, 0);
	assert.notEqual(text(ctx.loginErr), '');
});

test('the safety net does not fire behind a step that settled properly', async () => {
	const { view, ctx } = makeLogin({ login: { ok: true } }, PAUSE);
	ctx.showLoginModal(PID, 'code');
	fillStep(ctx, 'code');
	press(goOf(lastModal(view)));
	await sleep(PAUSE * 4);
	// A successful sign-in must not be followed by a "did not finish"
	// message from the net, nor by a retry pause.
	assert.equal(text(ctx.loginErr), '', 'the net spoke over a successful sign-in');
	assert.equal(ctx.loginRec(PID).cooldownUntil, 0, 'a successful sign-in opened a retry pause');
});

test('a step that rejects without a catch of its own still settles the attempt', async () => {
	const { view, ctx, plugin } = makeLogin({}, PAUSE);
	plugin.submitLogin = function () { return Promise.reject(new Error('rpcd went away')); };
	ctx.showLoginModal(PID, 'code');
	press(goOf(lastModal(view)));
	await sleep(PAUSE * 4);
	assert.equal(ctx.loginRec(PID).inFlight, 0, 'a rejected step wedged the sign-in');
	assert.ok(!goOf(lastModal(view)).disabled);
	assert.match(text(ctx.loginErr), /rpcd went away/,
		'the sign-in failed and the user was told nothing');
});

test('a provider whose plugin has no sign-in says so instead of hanging', async () => {
	const { view, ctx, plugin } = makeLogin({}, PAUSE);
	plugin.submitLogin = undefined;
	plugin.renderLogin = undefined;
	ctx.showLoginModal(PID, '');
	assert.match(text(ctx.loginBody), /no sign-in form/);
	press(goOf(lastModal(view)));
	await sleep(PAUSE * 4);
	assert.equal(ctx.loginRec(PID).inFlight, 0);
	assert.match(text(ctx.loginErr), /no sign-in form/);
});

// The other half of the property: while an attempt really is still on the
// wire, every reopen must reproduce the busy state rather than hand back a
// button.
for (const st of STEPS) {
	for (const reopens of [ 1, 2, 3 ]) {
		test(`a pending ${st.name} attempt is still pending after ${reopens} reopen(s)`, async () => {
			const { view, ctx } = makeLogin({ login: () => new Promise(() => {}) }, PAUSE);
			ctx.showLoginModal(PID, st.step);
			fillStep(ctx, st.step);
			press(goOf(lastModal(view)));
			await sleep(10);
			assert.equal(loginCalls(view), 1);

			for (let i = 0; i < reopens; i++) {
				cancelOf(lastModal(view)).attrs.click(EV);
				ctx.showLoginModal(PID, st.step);
				const btn = goOf(lastModal(view));
				assert.ok(btn.disabled,
					`reopen ${i + 1}: the button came back while the request is still running`);
				assert.equal(spinners(btn), 1,
					`reopen ${i + 1}: the reopened modal does not show the sign-in in progress`);
				assert.equal(ctx.loginRec(PID).inFlight, 1,
					`reopen ${i + 1}: the attempt stopped counting as in flight`);
				fillStep(ctx, st.step);
				press(btn);
				await sleep(10);
				assert.equal(loginCalls(view), 1,
					`reopen ${i + 1}: a press started a second real attempt`);
			}
		});
	}
}

// And the same breadth for the pause: the deadline is the other piece of
// state a reopen must not clear.
for (const st of STEPS) {
	for (const reopens of [ 1, 2, 3 ]) {
		test(`a pause on the ${st.name} step survives ${reopens} reopen(s)`, async () => {
			// Long enough that it cannot lapse while the test reopens.
			const { view, ctx } = makeLogin({ login: { ok: false, error: 'Incorrect login credentials.' } }, 30000);
			ctx.showLoginModal(PID, st.step);
			fillStep(ctx, st.step);
			press(goOf(lastModal(view)));
			await sleep(10);
			assert.equal(loginCalls(view), 1);

			for (let i = 0; i < reopens; i++) {
				cancelOf(lastModal(view)).attrs.click(EV);
				ctx.showLoginModal(PID, st.step);
				const btn = goOf(lastModal(view));
				assert.ok(btn.disabled, `reopen ${i + 1}: the pause was cleared`);
				assert.match(text(btn), /[0-9]/,
					`reopen ${i + 1}: the reopened modal does not show the remaining pause`);
				fillStep(ctx, st.step);
				press(btn);
				await sleep(10);
				assert.equal(loginCalls(view), 1,
					`reopen ${i + 1}: a press during the pause started a second real attempt`);
			}
			// Leave no 30 s countdown ticking behind the test.
			ctx.loginRec(PID).cooldownUntil = 0;
			clearTimeout(ctx.loginCooldownTimer);
		});
	}
}

// ── a late step must render into the dialog that is on screen ────────────
//
// The sign-in outliving its window is deliberate, and this is the other half
// of it. A dialog body captured in a closure used to receive the code field
// while the visible dialog still asked for the first step, with the step
// already moved on, so Continue on screen could only refuse locally and
// there was no way forward. The pending matrices above cannot see this:
// their pending promise never resolves. These resolve it.

// Identity, not text: the question is whether this exact node is part of
// the tree the user is looking at.
function containsNode(root, node) {
	if (root === node)
		return true;
	if (root == null || typeof root !== 'object')
		return false;
	if (Array.isArray(root))
		return root.some((c) => containsNode(c, node));
	return containsNode(root.children, node);
}

// The made-up form with Enter wired to the page's submit, the way a real
// plugin wires it.
function withEnter(plugin) {
	const base = Object.getPrototypeOf(plugin).renderLogin;
	plugin.renderLogin = function (api) {
		this.codeEl = null;
		this.tokenEl = null;
		const node = base.call(this, api);
		const el = this.codeEl || this.tokenEl;
		el.attrs.keydown = (ev) => { if (ev.key === 'Enter') api.submit(); };
		return node;
	};
	return plugin;
}

// A first step whose answer is held back until the test releases it; the
// code step that follows answers at once.
function lateLogin(pending) {
	let first = true;
	return function (pid, payload) {
		if (first) {
			first = false;
			return pending.promise;
		}
		return { ok: true };
	};
}

for (const reopens of [ 1, 2 ]) {
	test(`a pending first step that needs a code transitions the visible modal after ${reopens} reopen(s)`, async () => {
		const pending = deferred();
		const { view, ctx, plugin } = makeLogin({ login: lateLogin(pending) }, PAUSE);
		ctx.showLoginModal(PID, '');
		fillStep(ctx, '');
		press(goOf(lastModal(view)));
		await sleep(10);

		for (let i = 0; i < reopens; i++) {
			cancelOf(lastModal(view)).attrs.click(EV);
			ctx.showLoginModal(PID, '');
		}

		pending.resolve({ ok: false, next: { step: 'code' } });
		await sleep(20);

		const modal = lastModal(view);
		assert.equal(ctx.loginRec(PID).step, 'code');
		assert.ok(findOneClass(modal.children, 'acme-code'),
			'the visible modal never moved to the code step');
		assert.equal(findOneClass(modal.children, 'acme-token'), null,
			'the visible modal is still asking for the first step');
		assert.ok(containsNode(modal.children, plugin.codeEl),
			'the code field was rendered into a modal that is not on screen');
		assert.ok(containsNode(modal.children, ctx.loginErr),
			'the error area was moved out of the visible modal');

		// And the screen the user is looking at has to work.
		const btn = goOf(modal);
		assert.ok(!btn.disabled, 'Continue is dead on the code step');
		plugin.codeEl.value = '123456';
		press(btn);
		await sleep(10);
		assert.equal(loginCalls(view), 2,
			'pressing Continue on the visible modal submitted nothing');
		assert.deepEqual(view.rpcCalls.filter((c) => c.method === 'login')[1].args,
			[ PID, { step: 'code', code: '123456' } ]);
	});

	test(`Enter in the code field of a modal reopened ${reopens} time(s) submits`, async () => {
		const pending = deferred();
		const { view, ctx, plugin } = makeLogin({ login: lateLogin(pending) }, PAUSE);
		withEnter(plugin);
		ctx.showLoginModal(PID, '');
		fillStep(ctx, '');
		press(goOf(lastModal(view)));
		await sleep(10);
		for (let i = 0; i < reopens; i++) {
			cancelOf(lastModal(view)).attrs.click(EV);
			ctx.showLoginModal(PID, '');
		}
		pending.resolve({ ok: false, next: { step: 'code' } });
		await sleep(20);

		// The handler was built by whichever render ran last; it has to drive
		// the sign-in that is actually current.
		plugin.codeEl.value = '123456';
		plugin.codeEl.attrs.keydown({ key: 'Enter' });
		await sleep(10);
		assert.equal(loginCalls(view), 2,
			'Enter in the code field of the visible modal submitted nothing');
	});
}

test('a pending step that fails after a reopen reports into the visible modal', async () => {
	const pending = deferred();
	const { view, ctx } = makeLogin({ login: () => pending.promise }, PAUSE);
	ctx.showLoginModal(PID, '');
	fillStep(ctx, '');
	press(goOf(lastModal(view)));
	await sleep(10);
	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	pending.reject(new Error('rpcd went away'));
	await sleep(20);

	const modal = lastModal(view);
	assert.ok(containsNode(modal.children, ctx.loginErr),
		'the error area is not part of the modal on screen');
	assert.match(text(modal.children), /rpcd went away/,
		'the failure is invisible on the screen the user is looking at');
});

test('a pending step that succeeds after a reopen closes the dialog', async () => {
	const pending = deferred();
	const { view, ctx } = makeLogin({ login: () => pending.promise }, PAUSE);
	ctx.showLoginModal(PID, '');
	fillStep(ctx, '');
	press(goOf(lastModal(view)));
	await sleep(10);
	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	pending.resolve({ ok: true });
	await sleep(20);
	assert.equal(lastModal(view).open, false,
		'a sign-in that finished left the reopened dialog on screen');
	assert.equal(ctx.loginRec(PID).inFlight, 0);
});

// ── two accounts ─────────────────────────────────────────────────────────

for (const [ what, other, title ] of [
	[ 'another provider\'s', 'zeta1', 'Sign in to Zeta' ],
	[ 'another account\'s of the same provider', 'acme2', 'Sign in to Family (Acme VPN)' ]
]) {
	test(`a sign-in that finishes while ${what} dialog is open leaves that dialog alone`, async () => {
		const pending = deferred();
		const view = loadView({ rpc: { login: () => pending.promise } });
		const ctx = F.ctxWith(view.spec, {}, F.record());
		ctx.providers.zeta = F.record({ id: 'zeta', name: 'Zeta', plugin: F.plugin({ id: 'zeta', label: 'Zeta' }) });
		ctx.providerIds.push('zeta');
		ctx.accts.zeta1 = F.account({ id: 'zeta1', provider: 'zeta', label: 'Zeta', session: { logged_in: false } });
		ctx.accts.acme2 = F.account({ id: 'acme2', label: 'Family', session: { logged_in: false } });
		ctx.accountIds.push('zeta1', 'acme2');
		ctx.LOGIN_RETRY_PAUSE_MS = PAUSE;
		ctx.afterLogin = () => Promise.resolve();
		ctx.showLoginModal(PID, '');
		fillStep(ctx, '');
		press(goOf(lastModal(view)));
		await sleep(10);
		cancelOf(lastModal(view)).attrs.click(EV);
		ctx.showLoginModal(other, '');
		const otherModal = lastModal(view);
		pending.resolve({ ok: true });
		await sleep(20);
		assert.equal(otherModal.open, true, 'the other account\'s dialog was closed by this sign-in');
		assert.ok(!goOf(otherModal).disabled, 'the other account\'s Continue was taken over');
		assert.equal(ctx.loginRec(PID).inFlight, 0);
		assert.equal(ctx.loginRec(other).inFlight, 0, 'the other account took this sign-in as its own');
		assert.equal(otherModal.title, title);
		// The sign-in went to the account it was for, by its id.
		assert.deepEqual(view.rpcCalls.filter((c) => c.method === 'login').map((c) => c.args[0]), [ PID ]);
	});
}

// ── a step that runs by itself: the hooks a plugin drives it with ────────
// A sign-in confirmed elsewhere (a code shown here, confirmed in a browser)
// is asked about on a timer while its dialog is open: the plugin learns
// whether the dialog is still showing this sign-in (api.open()), can close
// it (api.close()), can answer that nothing changed ({ wait: true }), and
// names the dialog's two buttons for its steps (loginLabels).

test('{ wait: true }: the attempt ends, nothing is redrawn and the step stays', async () => {
	const { ctx, plugin, attempts, btn } = openLogin({ step: 'confirm' });
	let drawn = 0;
	const render = plugin.renderLogin;
	plugin.renderLogin = function (api) { drawn++; return render.call(this, api); };
	press(btn);
	await attempts[0].resolve({ wait: true });
	assert.equal(drawn, 0, 'the dialog body was redrawn for an answer that changed nothing');
	assert.equal(ctx.loginRec(PID).inFlight, 0, 'the attempt was left on the wire');
	assert.equal(ctx.loginRec(PID).step, 'confirm');
	assert.equal(ctx.loginRec(PID).cooldownUntil, 0, 'an answer that changed nothing opened a pause');
	assert.ok(!btn.disabled);
	assert.equal(text(ctx.loginErr), '');
});

test('api.open() is true while this sign-in\'s dialog is on screen, and false once it is closed', async () => {
	const { view, ctx, modal } = openLogin();
	const api = ctx.loginApi(PID);
	assert.equal(api.open(), true);
	cancelOf(modal).attrs.click(EV);
	assert.equal(api.open(), false, 'Cancel closed the dialog, but the sign-in still reads as on screen');
	ctx.showLoginModal(PID, '');
	assert.equal(ctx.loginApi(PID).open(), true, 'a reopened dialog reads as closed');
	assert.equal(lastModal(view).open, true);
});

test('api.open() is false once the sign-in has finished and its dialog closed', async () => {
	const { view, ctx, attempts, btn } = openLogin();
	const api = ctx.loginApi(PID);
	press(btn);
	await attempts[0].resolve({ ok: true });
	assert.equal(lastModal(view).open, false);
	assert.equal(api.open(), false);
});

test('api.close() closes the dialog the way Cancel does', () => {
	const { view, ctx } = openLogin();
	const api = ctx.loginApi(PID);
	api.close();
	assert.equal(lastModal(view).open, false);
	assert.equal(api.open(), false);
});

test('api.close() from a sign-in no longer on screen leaves the dialog shown since alone', () => {
	const { view, ctx, modal } = openLogin();
	const stale = ctx.loginApi(PID);
	cancelOf(modal).attrs.click(EV);
	ctx.accts.acme2 = F.account({ id: 'acme2', label: 'Family', session: { logged_in: false } });
	ctx.accountIds.push('acme2');
	ctx.showLoginModal('acme2', '');
	assert.equal(stale.open(), false, 'another account\'s dialog reads as this sign-in\'s');
	stale.close();
	assert.equal(lastModal(view).open, true, 'a stale close() shut another account\'s dialog');
});

test('an api from a dialog closed since cannot ask, close or read as open in the same account\'s dialog opened again', async () => {
	const { view, ctx, modal, attempts } = openLogin();
	const stale = ctx.loginApi(PID);
	cancelOf(modal).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	const shown = lastModal(view);
	assert.equal(stale.open(), false, 'the closed dialog reads as the one on screen');
	assert.equal(ctx.loginApi(PID).open(), true);
	await stale.submit();
	assert.equal(attempts.length, 0, 'the closed dialog started an attempt in the new one');
	stale.close();
	assert.equal(shown.open, true, 'the closed dialog closed the new one');
	ctx.loginApi(PID).submit();
	assert.equal(attempts.length, 1, 'the dialog on screen could not ask');
	await attempts[0].resolve({ wait: true });
});

test('api.abandon(): the attempt its dialog started changes nothing when it answers, even after a reopen', async () => {
	const { view, ctx, attempts, btn, plugin } = openLogin();
	let drawn = 0;
	const render = plugin.renderLogin;
	plugin.renderLogin = function (api) { drawn++; return render.call(this, api); };
	const api = ctx.loginApi(PID);
	press(btn);
	api.abandon();
	assert.equal(ctx.loginRec(PID).inFlight, 0, 'the abandoned attempt is still on the wire');
	assert.ok(!btn.disabled, 'the button stayed busy for an abandoned attempt');
	api.close();
	ctx.showLoginModal(PID, '');
	drawn = 0;
	await attempts[0].resolve({ next: { step: 'code', data: { hint: 'x' } } });
	assert.equal(drawn, 0, 'the abandoned attempt\'s step was drawn');
	assert.equal(ctx.loginRec(PID).step, '');
	assert.equal(lastModal(view).open, true);
});

test('api.abandon() from a dialog closed since leaves the attempt of the one shown now alone', async () => {
	const { view, ctx, modal, attempts } = openLogin();
	const stale = ctx.loginApi(PID);
	cancelOf(modal).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	press(goOf(lastModal(view)));
	const attempt = ctx.loginRec(PID).inFlight;
	assert.ok(attempt, 'no attempt in the dialog shown now');
	stale.abandon();
	assert.equal(ctx.loginRec(PID).inFlight, attempt, 'a closed dialog abandoned the attempt of the one shown now');
	await attempts[0].resolve({ wait: true });
});

test('loginLabels names the two buttons for the step; without it they stay Continue and Cancel', async () => {
	const plain = openLogin();
	assert.equal(text(plain.btn), 'Continue');
	assert.equal(text(cancelOf(plain.modal)), 'Cancel');

	const { view, ctx, plugin } = makeLogin({}, 25);
	plugin.loginLabels = (api) => (api.step === 'confirm' ? { submit: 'Check now', close: 'Close' }
		: { submit: 'Get a code' });
	const attempts = [];
	plugin.submitLogin = function () {
		const d = deferred();
		attempts.push(d);
		return d.promise;
	};
	ctx.showLoginModal(PID, '');
	const modal = lastModal(view);
	assert.equal(text(goOf(modal)), 'Get a code');
	assert.equal(text(cancelOf(modal)), 'Cancel', 'a label the plugin did not give changed');
	press(goOf(modal));
	assert.match(text(goOf(modal)), /Signing in/, 'the busy state lost its wording');
	attempts[0].resolve({ next: { step: 'confirm', data: {} } });
	await sleep(0);
	assert.equal(text(goOf(modal)), 'Check now', 'the label of the new step was not taken');
	assert.equal(text(cancelOf(modal)), 'Close');
});

test('a sign-in in progress without a session: the plugin\'s action for it is on the account row', () => {
	const view = loadView({});
	const ctx = F.ctxWith(view.spec);
	const plugin = ctx.accountPlugin(PID);
	plugin.statusAction = (action) => (action === 'device_pending'
		? { label: 'Show code', detail: 'sign-in in progress', explain: 'Confirm it in a browser.', handler: () => {} }
		: null);
	ctx.accts[PID].session = { logged_in: false, pending_action: 'device_pending' };
	const st = ctx.accountStatus(PID);
	assert.equal(st.short, 'sign-in in progress');
	assert.deepEqual(st.actions.map((a) => a.label), [ 'Show code' ]);
	assert.equal(st.explain, 'Confirm it in a browser.');
});

test('a pending action the plugin does not know leaves the plain sign-in in place', () => {
	const view = loadView({});
	const ctx = F.ctxWith(view.spec);
	ctx.accts[PID].session = { logged_in: false, pending_action: 'device_pending' };
	const st = ctx.accountStatus(PID);
	assert.equal(st.short, 'not signed in');
	assert.deepEqual(st.actions.map((a) => a.label), [ 'Sign in' ]);
});
