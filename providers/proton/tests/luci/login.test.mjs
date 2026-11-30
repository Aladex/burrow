// SPDX-License-Identifier: MIT
// The Proton sign-in, executed with the real plugin inside the real view.
// The page paces attempts for every provider (luci-app-burrow's
// overview-login.test.mjs); what is Proton's is tested here: the steps the
// plugin relays to the router, in order and with exactly these fields, the
// password staying in the browser, the server proof, and the code step.
//
// The SRP maths has its own suite (srp.test.mjs). loadCrypto() takes an
// existing window.ProtonSRP as already loaded, which is the seam used here.
//
// Run: node --test providers/proton/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, El, findOneClass, findAllClass, text } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import * as F from '../../../../luci-app-burrow/tests/fixtures.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/proton.js');
// The sign-in is the Proton account's (F.ctxWith names it proton1).
const PID = 'proton1';
const PASSWORD = 'correct horse battery staple';

const EV = { preventDefault: () => {}, stopPropagation: () => {} };
const press = (btn) => btn.attrs.click(EV);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const spinners = (btn) => findAllClass(btn, 'spinning').length;
const lastModal = (view) => view.modals[view.modals.length - 1];
const goOf = (modal) => findOneClass(modal.children, 'bw-login-go');
const cancelOf = (modal) => findOneClass(modal.children, 'bw-login-cancel');
const logins = (view) => view.rpcCalls.filter((c) => c.method === 'login').map((c) => c.args[1]);

// What the Proton provider module declares (proton.uc capabilities).
const CAPS = {
	login: 'browser_srp',
	hop_modes: [
		{ id: 'standard', entry: 'none', ipv6: true },
		{ id: 'secure_core', entry: 'fixed', ipv6: false },
		{ id: 'tor', entry: 'none', ipv6: false }
	],
	ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ '10.2.0.1' ], v6: [ 'fd54:20a4:d33b:b10c:0:2:0:1' ] } ],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: true,
	features: [ 'p2p', 'streaming', 'free' ],
	options: [ { name: 'app_version', scope: 'account', type: 'string', default: '',
		pattern: '/^linux-vpn-[a-z0-9-]+@[0-9]+\\.[0-9]+\\.[0-9]+$/' } ]
};

// The SRP stand-in records what it was handed, so a test can tell the
// password went into the proof and nowhere else.
let srpSeen = [];
function stubSRP(verify) {
	srpSeen = [];
	globalThis.window = {
		ProtonSRP: {
			prepareLogin: (p) => {
				srpSeen.push(p);
				return Promise.resolve({ clientEphemeral: 'CE', clientProof: 'CP', expectedServerProof: 'SP' });
			},
			verifyServerProof: verify || ((expected, got) => expected === got)
		}
	};
}

const PROOF_NEXT = { ok: false, next: { step: 'proof', data: {
	modulus: 'bW9k', server_ephemeral: 'c2U=', salt: 'c2FsdA==', srp_session: 'sess', version: 4 } } };

// The router's answers by step. Each entry is a value or a function of the
// payload; the default walks a sign-in without a second factor.
function router(over) {
	const steps = Object.assign({
		info: PROOF_NEXT,
		proof: { ok: true, data: { server_proof: 'SP' } },
		totp: { ok: true }
	}, over || {});
	return function (pid, payload) {
		const a = steps[(payload && payload.step) || 'info'];
		return typeof a === 'function' ? a(payload) : a;
	};
}

function makeLogin(login, pause) {
	const view = loadView({ rpc: { login: login || router() } });
	const plugin = view.loadPlugin(PLUGIN);
	const ctx = F.ctxWith(view.spec, {}, F.record({ id: 'proton', name: 'Proton VPN', caps: CAPS, plugin }));
	ctx.LOGIN_RETRY_PAUSE_MS = pause == null ? 25 : pause;
	ctx.afterLogins = [];
	ctx.afterLogin = (pid) => { ctx.afterLogins.push(pid); return Promise.resolve(); };
	return { view, ctx, plugin: ctx.accountPlugin(PID) };
}

function fillCredentials(plugin) {
	plugin.userEl.value = 'user@proton.me';
	plugin.passEl.value = PASSWORD;
}

test('the plugin answers to the contract version and the provider id', () => {
	const view = loadView();
	const plugin = view.loadPlugin(PLUGIN);
	assert.equal(plugin.contract_version, 2);
	assert.equal(plugin.id, 'proton');
});

test('the first step asks for the username and password, and says where the password goes', () => {
	stubSRP();
	const { view, ctx } = makeLogin();
	ctx.showLoginModal(PID, '');
	const body = text(lastModal(view).children);
	assert.match(body, /Proton username/);
	assert.match(body, /Password/);
	assert.match(body, /never reaches the router/);
	assert.equal(lastModal(view).title, 'Sign in to Proton VPN');
});

test('a sign-in relays info, then proof, with exactly these fields', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin();
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.deepEqual(logins(view), [
		{ step: 'info', username: 'user@proton.me' },
		{ step: 'proof', username: 'user@proton.me', srp_session: 'sess',
			client_ephemeral: 'CE', client_proof: 'CP' }
	]);
	assert.ok(view.rpcCalls.filter((c) => c.method === 'login').every((c) => c.args[0] === PID),
		'a step was relayed for another provider');
	// The proof was computed from the parameters the router relayed.
	assert.deepEqual(srpSeen, [ { version: 4, username: 'user@proton.me', password: PASSWORD,
		saltBase64: 'c2FsdA==', modulusBase64: 'bW9k', serverEphemeralBase64: 'c2U=' } ]);
	assert.equal(lastModal(view).open, false, 'a finished sign-in left the dialog open');
	assert.deepEqual(ctx.afterLogins, [ PID ]);
});

test('the password never leaves the browser', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ proof: { ok: false, next: { step: 'totp',
		data: { server_proof: 'SP' } } } }));
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	press(goOf(lastModal(view)));
	await sleep(10);
	plugin.totpEl.value = '123456';
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.equal(logins(view).length, 3);
	assert.ok(!JSON.stringify(view.rpcCalls).includes(PASSWORD),
		'the password was sent to the router');
	assert.equal(srpSeen[0].password, PASSWORD, 'the proof was not computed from the password');
});

test('a successful password step restores the button', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin();
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	fillCredentials(plugin);
	await ctx.submitLogin();
	assert.ok(!btn.disabled, 'the button is left disabled after a successful sign-in');
	assert.match(text(btn), /Continue/);
	assert.equal(spinners(btn), 0, 'the spinner outlives the sign-in');
});

test('a server proof that does not verify stops the sign-in', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ proof: { ok: true, data: { server_proof: 'FORGED' } } }), 400);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	fillCredentials(plugin);
	press(btn);
	await sleep(10);
	assert.match(text(ctx.loginErr), /server proof did not verify/);
	assert.equal(lastModal(view).open, true, 'an unverified server was trusted');
	assert.deepEqual(ctx.afterLogins, [], 'the page went on as signed in');
	assert.ok(btn.disabled, 'an aborted sign-in did not pause');
});

test('a server proof that does not verify stops a sign-in that wants a code too', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ proof: { ok: false, next: { step: 'totp',
		data: { server_proof: 'FORGED' } } } }), 400);
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.match(text(ctx.loginErr), /server proof did not verify/);
	assert.notEqual(ctx.loginRec(PID).step, 'totp', 'the code step was offered for an unverified server');
});

test('a password step that needs a code hands a usable button to the code step', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ proof: { ok: false, next: { step: 'totp',
		data: { server_proof: 'SP' } } } }));
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	fillCredentials(plugin);
	press(btn);
	assert.ok(btn.disabled, 'the button was never taken away');
	await sleep(10);
	assert.equal(ctx.loginRec(PID).step, 'totp');
	assert.ok(!btn.disabled, 'the two-factor step starts with a dead button');
	assert.match(text(btn), /Continue/);
	const body = text(lastModal(view).children);
	assert.match(body, /Two-factor code/);
	assert.match(body, /Password accepted for user@proton\.me/);
	assert.doesNotMatch(body, /Proton username/);
});

test('the code step relays the code and finishes the sign-in', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ proof: { ok: false, next: { step: 'totp',
		data: { server_proof: 'SP' } } } }));
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	press(goOf(lastModal(view)));
	await sleep(10);
	plugin.totpEl.value = ' 123456 ';
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.deepEqual(logins(view)[2], { step: 'totp', code: '123456' });
	assert.equal(lastModal(view).open, false);
	assert.deepEqual(ctx.afterLogins, [ PID ]);
});

test('a password step Proton refuses lands in the pause, not back on Continue', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ info: { ok: false,
		error: 'Incorrect login credentials. Please try again. (Code 8002, HTTP 422)', code: 'bad_credentials' } }), 400);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	fillCredentials(plugin);
	press(btn);
	await sleep(10);
	assert.match(text(ctx.loginErr), /Code 8002/,
		"Proton's own message did not reach the user");
	assert.ok(btn.disabled, 'a refused sign-in leaves the button ready for another');
	assert.equal(logins(view).length, 1, 'a refused info step went on to the proof');
});

test('a refused proof is shown with Proton\'s words, and paced', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ proof: { ok: false,
		error: 'Incorrect login credentials. Please try again. (Code 8002, HTTP 422)', code: 'bad_credentials' } }), 400);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	fillCredentials(plugin);
	press(btn);
	await sleep(10);
	assert.match(text(ctx.loginErr), /Code 8002/);
	assert.ok(btn.disabled);
});

test('a version refusal keeps its <version> placeholder as text', async () => {
	stubSRP();
	const msg = "This version of the app is no longer supported (Code 5003, HTTP 422) — set option proton_app_version 'linux-vpn-gtk@<version>'";
	const { view, ctx, plugin } = makeLogin(router({ info: { ok: false, error: msg, code: 'client_rejected' } }), 400);
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.match(text(ctx.loginErr), /linux-vpn-gtk@<version>/);
});

test('an empty username or password never reaches the router and costs no pause', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router(), 400);
	ctx.showLoginModal(PID, '');
	const btn = goOf(lastModal(view));
	plugin.userEl.value = 'user@proton.me';
	press(btn);
	await sleep(10);
	assert.deepEqual(logins(view), []);
	assert.match(text(ctx.loginErr), /username and password/);
	assert.ok(!btn.disabled);
});

test('a refusal that never reached Proton costs no pause', async () => {
	const { view, ctx, plugin } = makeLogin(router(), 400);
	ctx.showLoginModal(PID, 'totp');
	const btn = goOf(lastModal(view));
	plugin.totpEl.value = 'nonsense';
	press(btn);
	await sleep(10);
	// Nothing was sent, so there is no attempt to be paced: the user has to
	// be able to fix the typo at once.
	assert.deepEqual(logins(view), []);
	assert.ok(!btn.disabled, 'a local typo locked the button');
	assert.match(text(btn), /Continue/);
	assert.match(text(ctx.loginErr), /6-digit/);
});

test('a wrong code keeps the code step, clears the field and pauses', async () => {
	const { view, ctx, plugin } = makeLogin(router({ totp: { ok: false,
		error: 'Incorrect code (Code 8002, HTTP 422)', code: 'second_factor' } }), 400);
	ctx.showLoginModal(PID, 'totp');
	const btn = goOf(lastModal(view));
	plugin.totpEl.value = '654321';
	press(btn);
	await sleep(10);
	assert.deepEqual(logins(view), [ { step: 'totp', code: '654321' } ]);
	assert.equal(ctx.loginRec(PID).step, 'totp', 'a wrong code sent the user back to the password');
	assert.match(text(lastModal(view).children), /Two-factor code/);
	assert.equal(plugin.totpEl.value, '', 'the wrong code was left in the field');
	assert.match(text(ctx.loginErr), /Incorrect code/);
	assert.ok(btn.disabled, 'a wrong code was not paced');
	plugin.totpEl.value = '123456';
	press(btn);
	await sleep(10);
	assert.equal(logins(view).length, 1, 'a press during the pause relayed another code');
	ctx.loginRec(PID).cooldownUntil = 0;
	clearTimeout(ctx.loginCooldownTimer);
});

test('a wrong code can be retyped once the pause is over, without the password', async () => {
	let n = 0;
	const { view, ctx, plugin } = makeLogin(router({ totp: () => (++n === 1)
		? { ok: false, error: 'Incorrect code', code: 'second_factor' } : { ok: true } }), 25);
	ctx.showLoginModal(PID, 'totp');
	plugin.totpEl.value = '654321';
	press(goOf(lastModal(view)));
	await sleep(120);
	plugin.totpEl.value = '123456';
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.deepEqual(logins(view).map((p) => p.step), [ 'totp', 'totp' ]);
	assert.equal(lastModal(view).open, false);
});

// A sign-in left waiting for its code (the router reports action
// 'second_factor') resumes at the code form from the provider's row.
test('a pending second factor resumes at the code form from the account\'s row', async () => {
	const { view, ctx, plugin } = makeLogin(router());
	view.globals.ui.createHandlerFn = (self, fn, ...args) => () => self[fn](...args);
	ctx.acct(PID).session = { logged_in: false, action: 'second_factor' };
	ctx.provListEl = El('div', {});
	ctx.renderBand();
	assert.match(text(ctx.provListEl), /second factor required/);
	const btn = findAllClass(ctx.provListEl, 'cbi-button-apply')
		.find((b) => b.attrs['data-bw-focus'] === 'login');
	assert.ok(btn, 'the card offers no way to enter the code');
	assert.match(text(btn), /Enter code/);
	btn.attrs.click(EV);
	assert.equal(ctx.loginRec(PID).step, 'second_factor');
	assert.match(text(lastModal(view).children), /Two-factor code/);
	assert.doesNotMatch(text(lastModal(view).children), /Proton username/);
	plugin.totpEl.value = '123456';
	press(goOf(lastModal(view)));
	await sleep(10);
	assert.deepEqual(logins(view), [ { step: 'totp', code: '123456' } ]);
	assert.equal(lastModal(view).open, false);
});

test('reopening the first step offers the username already typed', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router({ info: { ok: false, error: 'nope' } }), 25);
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	press(goOf(lastModal(view)));
	await sleep(10);
	cancelOf(lastModal(view)).attrs.click(EV);
	ctx.showLoginModal(PID, '');
	assert.equal(plugin.userEl.value, 'user@proton.me');
	assert.equal(plugin.passEl.value || '', '', 'the password survived the dialog');
});

// ── Proton's steps end, whatever the router does ─────────────────────────

const OUTCOMES = [
	{ name: 'the RPC rejects', answer: () => Promise.reject(new Error('XHR request failed')) },
	{ name: 'the RPC answers with an error', answer: { ok: false, error: 'Incorrect login credentials.' } },
	{ name: 'the RPC answers with nothing', answer: undefined }
];

for (const outcome of OUTCOMES) {
	for (const where of [ 'info', 'proof', 'totp' ]) {
		test(`the ${where} step recovers when ${outcome.name}`, async () => {
			stubSRP();
			const answer = outcome.answer;
			const { view, ctx, plugin } = makeLogin(router({ [where]: () => (typeof answer === 'function' ? answer() : answer) }), 30);
			const step = where === 'totp' ? 'totp' : '';
			ctx.showLoginModal(PID, step);
			if (step)
				plugin.totpEl.value = '123456';
			else
				fillCredentials(plugin);
			press(goOf(lastModal(view)));
			await sleep(150);
			const btn = goOf(lastModal(view));
			assert.equal(ctx.loginRec(PID).inFlight, 0, 'the attempt is still marked in flight');
			assert.ok(!btn.disabled, 'Continue is still disabled');
			assert.match(text(btn), /Continue/);
			assert.notEqual(text(ctx.loginErr), '', 'the failure was not said');
			const before = logins(view).length;
			if (step)
				plugin.totpEl.value = '123456';
			else
				fillCredentials(plugin);
			press(btn);
			await sleep(10);
			assert.ok(logins(view).length > before, 'the button looks alive but a press starts nothing');
		});
	}
}

// ── a late Proton step renders into the dialog on screen ─────────────────

function deferred() {
	let settle, fail;
	const promise = new Promise((res, rej) => { settle = res; fail = rej; });
	return { promise, resolve: settle, reject: fail };
}

function containsNode(root, node) {
	if (root === node)
		return true;
	if (root == null || typeof root !== 'object')
		return false;
	if (Array.isArray(root))
		return root.some((c) => containsNode(c, node));
	return containsNode(root.children, node);
}

for (const reopens of [ 1, 2 ]) {
	test(`a pending proof that needs a code moves the visible dialog to the code step after ${reopens} reopen(s)`, async () => {
		stubSRP();
		const pending = deferred();
		const { view, ctx, plugin } = makeLogin(router({ proof: () => pending.promise }), 30);
		ctx.showLoginModal(PID, '');
		fillCredentials(plugin);
		press(goOf(lastModal(view)));
		await sleep(10);
		for (let i = 0; i < reopens; i++) {
			cancelOf(lastModal(view)).attrs.click(EV);
			ctx.showLoginModal(PID, '');
		}
		pending.resolve({ ok: false, next: { step: 'totp', data: { server_proof: 'SP' } } });
		await sleep(20);
		const modal = lastModal(view);
		assert.match(text(modal.children), /Two-factor code/);
		assert.doesNotMatch(text(modal.children), /Proton username/);
		assert.ok(containsNode(modal.children, plugin.totpEl),
			'the code field was rendered into a dialog that is not on screen');
		// Enter in the visible code field drives the current sign-in.
		plugin.totpEl.value = '123456';
		plugin.totpEl.attrs.keydown({ key: 'Enter' });
		await sleep(10);
		assert.deepEqual(logins(view).pop(), { step: 'totp', code: '123456' });
		assert.equal(lastModal(view).open, false);
	});
}

test('Enter in the password field submits the first step', async () => {
	stubSRP();
	const { view, ctx, plugin } = makeLogin(router());
	ctx.showLoginModal(PID, '');
	fillCredentials(plugin);
	plugin.passEl.attrs.keydown({ key: 'Enter' });
	await sleep(10);
	assert.equal(logins(view)[0].step, 'info');
	assert.equal(lastModal(view).open, false);
});
