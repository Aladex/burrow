// SPDX-License-Identifier: MIT
// The page's furniture: what the cards say when nothing is wrong, and the
// layout rules that keep them from pushing a phone sideways.
//
// The one mistake behind every layout complaint on this page (a wrapping
// row, a selected-location entry that grew without bound, a picker row that
// widened the form) was relying on flex-wrap for a "text + action" pair. The
// fix is always the same shape: an explicit grid where only the text column
// flexes, with min-width:0 all the way up. These tests pin that shape,
// because it is invisible in a screenshot and easy to lose in a refactor.
//
// The provider's own settings block in its row's detail is the plugin's;
// its layout is tested with the plugin (providers/<id>/tests/luci).
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, text, findClass, findOneClass, findAllClass,
	El } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

const { spec, src } = loadView();
const EV = { preventDefault: () => {}, stopPropagation: () => {} };

// Dates are always derived from now: a literal would sit in the future today
// and in the past next year, and the card branches on exactly that.
const DAY = 24 * 60 * 60 * 1000;
const inDays = (n) => Math.floor((Date.now() + n * DAY) / 1000);

// A long country name and a country narrowed to a long list of cities.
const mode = (n) => ({ standard: { count: n, load: null } });
const COUNTRIES = [
	F.row('ba', 'BA', mode(12), 12),
	F.row('us', 'US', mode(2143), 1802, [
		{ code: 'us-atl', name: 'Atlanta', modes: mode(40), ipv6_count: 0 },
		{ code: 'us-chi', name: 'Chicago', modes: mode(60), ipv6_count: 0 },
		{ code: 'us-dal', name: 'Dallas', modes: mode(55), ipv6_count: 0 },
		{ code: 'us-lax', name: 'Los Angeles', modes: mode(90), ipv6_count: 0 },
		{ code: 'us-nyc', name: 'New York City', modes: mode(200), ipv6_count: 0 } ])
];

// The Providers tab row of the one provider, rendered for `session`.
function band(session) {
	const ctx = F.ctxWith(spec, {}, F.record({ session }));
	ctx.provListEl = El('div', { class: 'bw-accounts' });
	ctx.renderBand();
	ctx.card = ctx._provRows[F.AID].wrap;
	return ctx;
}

function stateCard(status, extra) {
	const ctx = F.ctxWith(spec, Object.assign({ status: Object.assign({ provider: F.PID, account: F.AID }, status) },
		extra || {}));
	ctx.updateStatusBand();
	return ctx;
}

const CONNECTED = {
	state: 'connected', configured: true, enabled: true, gateway: 'GB#264',
	location: { country: 'gb', city: 'gb-london' },
	endpoint: '146.70.204.162:51820',
	latest_handshake_seconds: 62,
	ipv6: { mode: 'auto', active: true },
	rotation: { enabled: true },
	registration: { present: true, days_left: 311 }
};

// ── the provider row in the healthy state ────────────────────────────────

test('a provider row is one line; what it cannot say waits in its detail', () => {
	const ctx = band({ logged_in: true, expires_at: inDays(26) });
	assert.equal(findAllClass(ctx.card, 'bw-prov-row').length, 1, 'one row per provider');
	assert.match(findClass(ctx.card, 'bw-prov-state'), /signed in/,
		'the one line still has to say the account is signed in');
	assert.ok(findOneClass(ctx.card, 'bw-prov-detail').classList.contains('hidden'),
		'the detail is closed until it is asked for');
});

test('the healthy line still names the session horizon', () => {
	const when = inDays(26);
	const ctx = band({ logged_in: true, expires_at: when });
	const detail = findClass(ctx.card, 'bw-prov-state');
	const day = String(new Date(when * 1000).getDate());
	assert.ok(detail.includes(day),
		'the detail must carry the session expiry date, got ' + JSON.stringify(detail));
});

for (const [ name, session, needle ] of [
	[ 'expired', { logged_in: false, action: 'login', expires_at: inDays(-1) }, 'tunnels keep running' ],
	[ 'second-factor', { logged_in: false, action: 'second_factor' }, 'password was accepted' ],
	[ 'signed-out', { logged_in: false, action: 'login' }, 'fetch the server list' ]
]) {
	test('the ' + name + ' card keeps its explanation, because it is the one that needs action', () => {
		const ctx = band(session);
		assert.ok(text(ctx.card).includes(needle),
			'a state that asks the user to do something must still explain itself: ' + text(ctx.card));
	});
}

test('the row is the account\'s, named by its label', () => {
	const ctx = band({ logged_in: true, expires_at: inDays(26) });
	assert.equal(findClass(ctx.card, 'bw-prov-name'), 'Acme VPN');
});

// ── the state card's facts ───────────────────────────────────────────────

test('the facts are labelled pairs, not a run-on line', () => {
	const ctx = stateCard(CONNECTED, {
		_acctInfo: { [F.AID]: { plan: 'Unlimited', devices_max: 11, devices_used: 3 } },
		extIp: { key: 'main|GB#264', ip: '146.70.204.166' }
	});
	const facts = findAllClass(ctx.stateEl, 'bw-fact');
	const labels = facts.map((f) => text(f.children[0]));
	assert.deepEqual(labels,
		[ 'Networks', 'Handshake', 'IPv6', 'Rotation', 'Key', 'External IP', 'Plan' ],
		'every fact must carry its own label');
	// The label is the only place the word appears.
	assert.ok(!text(facts[1].children[1]).includes('Handshake'),
		'the value must not repeat its own label');
	// Each value in its own element is what lets it ellipsise on its own.
	for (const f of facts)
		assert.equal(f.children.length, 2, 'a fact is exactly a label and a value');
	assert.equal(text(facts[4].children[1]), 'expires in 311 days');
});

test('the header detail is joined with commas, not middots', () => {
	const ctx = stateCard(CONNECTED);
	const detail = findClass(ctx.stateEl, 'bw-grow');
	assert.match(detail, /^GB#264, /, detail);
	assert.ok(!detail.includes('·'), 'a middot run-on in the header: ' + detail);
});

test('a fact with nothing to say is left out rather than shown empty', () => {
	const ctx = stateCard({ state: 'disconnected', configured: true, enabled: true });
	const labels = findAllClass(ctx.stateEl, 'bw-fact').map((f) => text(f.children[0]));
	assert.ok(!labels.includes('External IP'));
	assert.ok(!labels.includes('Key'));
	assert.ok(!labels.includes('Plan'));
});

test('the account is a fact only when there is more than one', () => {
	const one = stateCard(CONNECTED);
	assert.ok(!findAllClass(one.stateEl, 'bw-fact').map((f) => text(f.children[0])).includes('Account'));
	const other = F.record({ id: 'zeta', name: 'Zeta', plugin: F.plugin({ id: 'zeta', label: 'Zeta' }) });
	const two = stateCard(CONNECTED, {
		providers: { [F.PID]: F.record(), zeta: other } });
	const fact = findAllClass(two.stateEl, 'bw-fact').find((f) => text(f.children[0]) === 'Account');
	assert.ok(fact, 'with two accounts the card does not say whose tunnel this is');
	assert.equal(text(fact.children[1]), 'Acme VPN');
	// Two accounts of one service: the label, and the service beside it.
	const same = stateCard(Object.assign({}, CONNECTED, { account: 'acme2' }), {
		accts: { [F.AID]: F.account(), acme2: F.account({ id: 'acme2', label: 'Family' }) } });
	assert.equal(text(findAllClass(same.stateEl, 'bw-fact').find((f) => text(f.children[0]) === 'Account')
		.children[1]), 'Family (Acme VPN)');
});

test('the facts grid is one column when narrow, so nothing is truncated there', () => {
	// An IPv4 address has no space to wrap at: a narrow column can only cut it.
	assert.ok(src.includes('.bw-facts{display:grid;grid-template-columns:minmax(0,1fr);'),
		'the facts grid must be a single column below 34em');
	assert.ok(src.includes('@media (min-width:34em){.bw-facts{display:flex;flex-wrap:wrap'),
		'above 34em the facts flow, because forcing columns there truncated the IP');
	assert.ok(/@media \(min-width:34em\)\{[^@]*\.bw-facts \.bw-fact span\{white-space:nowrap\}\}/
		.test(src),
	'values go nowrap only where they flow; below that they may wrap rather than be cut');
});

// ── actions follow available width ───────────────────────────────────────

test('every action is inline from 34em, and More only below it', () => {
	assert.ok(src.includes('.bw-sec{display:none;'),
		'the secondary actions start hidden, for the narrow case');
	assert.ok(src.includes('@media (min-width:34em){.bw-sec{display:flex}'),
		'from 34em the secondary actions are simply there');
	assert.ok(/@media \(min-width:34em\)\{[^}]*\}[^@]*\.bw-kebab\{display:none\}\}/.test(src),
		'More must be hidden inside the same 34em query');
});

test('More is offered only when it has something to reveal', () => {
	const live = stateCard(CONNECTED);
	const more = findOneClass(live.stateEl, 'bw-kebab');
	assert.ok(more, 'a connected instance has four actions and needs the narrow-screen fallback');
	assert.equal(text(more), 'More', 'More is a word, not a glyph');
	// Nothing configured yet: Refresh is the only action, so it is primary
	// and there is nothing for More to hide.
	const bare = stateCard({ state: 'not_configured' });
	assert.equal(findOneClass(bare.stateEl, 'bw-kebab'), null,
		'a More that opens onto nothing is an extra click for nothing');
	assert.equal(findAllClass(bare.stateEl, 'bw-sec').length, 0);
});

test('pressing More opens the secondary actions', () => {
	const ctx = stateCard(CONNECTED);
	const more = findOneClass(ctx.stateEl, 'bw-kebab');
	assert.ok(!ctx.stateEl.classList.contains('bw-acts-open'));
	more.attrs.click(EV);
	assert.ok(ctx.stateEl.classList.contains('bw-acts-open'),
		'More must actually reveal the actions it stands for');
	more.attrs.click(EV);
	assert.ok(!ctx.stateEl.classList.contains('bw-acts-open'));
});

test('the status poll does not close an open action menu', () => {
	// The cards are repainted every five seconds, and the repaint assigns
	// className wholesale.
	const ctx = stateCard(CONNECTED);
	findOneClass(ctx.stateEl, 'bw-kebab').attrs.click(EV);
	assert.ok(ctx.stateEl.classList.contains('bw-acts-open'));
	ctx.updateStatusBand();
	assert.ok(ctx.stateEl.classList.contains('bw-acts-open'),
		'the repaint closed the menu');
	findOneClass(ctx.stateEl, 'bw-kebab').attrs.click(EV);
	ctx.updateStatusBand();
	assert.ok(!ctx.stateEl.classList.contains('bw-acts-open'));
});

test('an open account detail stays open across the poll\'s repaint', () => {
	const ctx = band({ logged_in: true, expires_at: inDays(26) });
	findOneClass(ctx.card, 'bw-prov-exp').attrs.click(EV);
	ctx.renderBand();
	assert.ok(!findOneClass(ctx._provRows[F.AID].wrap, 'bw-prov-detail').classList.contains('hidden'),
		'renderBand runs on the same five-second poll');
	assert.equal(findOneClass(ctx.card, 'bw-prov-exp').attrs['aria-expanded'], 'true');
});

test('the primary action stays outside More', () => {
	const ctx = stateCard(CONNECTED);
	const acts = findOneClass(ctx.stateEl, 'bw-acts');
	assert.match(text(acts), /Reconnect/,
		'the action a user came for must never be one click deeper');
	const sec = text(findOneClass(ctx.stateEl, 'bw-sec'));
	for (const label of [ 'Refresh', 'Rotate now', 'Disable' ])
		assert.ok(sec.includes(label), label + ' belongs to the secondary set');
});

// ── the selected set is an aligned list ──────────────────────────────────

function poolCtx(seed) {
	const view = loadView({ uci: F.uciWith({ hop_mode: 'standard', locations: seed }) });
	const ctx = F.ctxWith(view.spec, {
		locations: { available: true, countries: COUNTRIES } });
	ctx.buildConnection();
	return ctx;
}

test('the selected set is one aligned row per country, not a pill', () => {
	const ctx = poolCtx([ 'ba', 'us-atl', 'us-chi', 'us-dal', 'us-lax', 'us-nyc' ]);
	assert.equal(findAllClass(ctx.poolChips, 'bw-chip').length, 0,
		'chips had no width bound and fell apart with a real selection');
	const rows = findAllClass(ctx.poolChips, 'bw-selrow');
	assert.equal(rows.length, 2, 'one row per country: BA and US');
	for (const r of rows) {
		assert.ok(findOneClass(r, 'bw-selname'), 'the name needs its own column to ellipsise in');
		assert.ok(findOneClass(r, 'bw-seldetail'), 'the detail is a column, not part of the name');
		assert.ok(findOneClass(r, 'bw-selx'), 'each row removes its own country');
	}
});

test('a long city list stays inside the name column', () => {
	const ctx = poolCtx([ 'us-atl', 'us-chi', 'us-dal', 'us-lax', 'us-nyc' ]);
	const row = findAllClass(ctx.poolChips, 'bw-selrow')[0];
	assert.match(text(findOneClass(row, 'bw-selname')), /Atlanta.*New York City/,
		'the cities are still named');
	// Servers, the unit a whole country shows too: "5 cities" beside
	// "231 servers" was two units in one column.
	assert.match(text(findOneClass(row, 'bw-seldetail')), /^\d+ servers$/,
		'the count is its own column so the name can be cut instead');
	assert.ok(src.includes('.bw-selrow .bw-selname{min-width:0;overflow:hidden;' +
		'text-overflow:ellipsis;white-space:nowrap}'),
	'the name column is the only one allowed to lose text');
	assert.ok(src.includes('.bw-selrow{display:grid;' +
		'grid-template-columns:auto minmax(0,1fr) auto auto;'),
	'flag | name | detail | remove, with only the name flexing');
});

test('the remove button on a row drops that country', () => {
	const ctx = poolCtx([ 'ba', 'us-atl' ]);
	const rows = findAllClass(ctx.poolChips, 'bw-selrow');
	findOneClass(rows[0], 'bw-selx').attrs.click(EV);
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), [ 'us-atl' ],
		'removing BA must leave the US selection alone');
});

test('the row itself still opens the country editor', () => {
	const ctx = poolCtx([ 'ba' ]);
	const row = findAllClass(ctx.poolChips, 'bw-selrow')[0];
	row.attrs.click(EV);
	assert.equal(ctx._poolCountry, 'ba');
	assert.ok(ctx._poolEdit);
});

// ── the min-width:0 chain ────────────────────────────────────────────────

test('the fieldset can shrink, the root cause of the sideways page', () => {
	// A <fieldset> carries a UA default of min-width:min-content, so
	// .cbi-section refuses to go below the widest nowrap thing inside it and
	// drags the document with it.
	assert.ok(src.includes('fieldset.cbi-section{min-width:0}'),
		'fieldset.cbi-section{min-width:0} is the fix and it is one line');
});

test('the chain continues down to the picker row', () => {
	// A flex item defaults to min-width:auto, so a nowrap descendant's
	// min-content width propagates outward one ancestor at a time.
	for (const rule of [
		'.cbi-value-field,.bw-pool-wrap,.bw-pool-panel,.bw-sel{min-width:0}',
		'.bw-pool-row .grow{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis}'
	])
		assert.ok(src.includes(rule), 'missing: ' + rule);
});

test('the header line is a grid with exactly one flexing column', () => {
	assert.ok(src.includes('.bw-line{display:grid;' +
		'grid-template-columns:auto auto minmax(0,1fr) auto auto;'),
	'led, label, detail, primary, secondary: only the detail may flex');
	// Five columns for five items: a fifth item on a four-column template
	// wraps to a second row.
	const cols = /\.bw-line\{display:grid;grid-template-columns:([^;]*);/.exec(src)[1];
	assert.equal(cols.split(' ').length, 5,
		'the template must have a column per header item, got ' + cols);
	// It wraps instead of cutting: on a phone the cut part was the
	// tunnel's location and the session's date.
	assert.ok(src.includes('.bw-line .bw-grow{min-width:0;overflow-wrap:break-word}'),
		'the flexing column wraps, and nothing in it is cut');
	assert.ok(!/\.bw-line \.bw-grow\{[^}]*(ellipsis|nowrap)/.test(src),
		'the header detail must not be ellipsised');
});

test('the select-and-button row is a grid, so the select shrinks and the button cannot wrap', () => {
	// The rule lives in the app's stylesheet; plugins (the Proton client
	// version picker) put their select and button in it.
	assert.ok(src.includes('.bw-verrow{display:grid;grid-template-columns:minmax(0,1fr) auto;'),
		'the row must be minmax(0,1fr) auto');
	assert.ok(src.includes('.bw-verrow select{min-width:0;width:100%}'),
		'a select will not shrink below its longest option without min-width:0');
	assert.ok(src.includes('.bw-verrow button{white-space:nowrap'),
		'the button is the column that must never wrap');
});

// ── a session the provider keeps but cannot use ──────────────────────────
// An action other than the sign-in form or a pending second factor (Mullvad:
// account_expired) means the provider still holds the session. Whatever the
// plugin offers for it, the card always offers Sign out as well: otherwise a
// user with another account is stuck with the one that no longer works.

// The buttons of a card, by their focus key.
function buttons(node) {
	const out = {};
	const walk = (n) => {
		if (!n || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.tag === 'button' && n.attrs && n.attrs['data-bw-focus'])
			out[n.attrs['data-bw-focus']] = n;
		walk(n.children);
	};
	walk(node);
	return out;
}

// The made-up provider with a plugin that renders `expired_plan`.
function bandWithAction(session, render) {
	const plug = F.plugin();
	if (render)
		plug.statusAction = (action) => (action === 'expired_plan'
			? { label: 'Check again', detail: 'no time left', handler: () => {} } : null);
	const ctx = F.ctxWith(spec, {}, F.record({ session, plugin: plug }));
	ctx.provListEl = El('div', { class: 'bw-accounts' });
	ctx.renderBand();
	ctx.card = ctx._provRows[F.AID].wrap;
	return ctx;
}

test('a kept session the plugin renders offers the plugin\'s action and Sign out', () => {
	const ctx = bandWithAction({ logged_in: false, action: 'expired_plan' }, true);
	const b = buttons(ctx.card);
	assert.ok(b.login && text(b.login).includes('Check again'), 'the plugin\'s action: ' + text(ctx.card));
	assert.ok(b['sign-out'] && text(b['sign-out']) === 'Sign out', 'no way out of the session: ' + text(ctx.card));
});

test('a kept session the plugin does not render still offers Sign out next to Sign in', () => {
	const ctx = bandWithAction({ logged_in: false, action: 'expired_plan' }, false);
	const b = buttons(ctx.card);
	assert.ok(b.login && text(b.login) === 'Sign in', text(ctx.card));
	assert.ok(b['sign-out'], 'no way out of the session: ' + text(ctx.card));
});

for (const [ name, session ] of [
	[ 'no session', { logged_in: false, action: 'login' } ],
	[ 'a pending second factor', { logged_in: false, action: 'second_factor' } ],
	[ 'an expired session', { logged_in: false, action: 'login', expires_at: inDays(-1) } ]
]) {
	test('with ' + name + ' there is nothing to sign out of', () => {
		const ctx = bandWithAction(session, true);
		assert.equal(buttons(ctx.card)['sign-out'], undefined, text(ctx.card));
	});
}

test('Sign out on a kept session signs out of that account, and a failure says so', async () => {
	for (const [ answer, kind ] of [ [ { ok: true }, 'info' ], [ { error: 'the store refused' }, 'error' ] ]) {
		const view = loadView({ rpc: { logout: answer, session_state: { logged_in: false, action: 'login' } } });
		view.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
		const plug = F.plugin();
		plug.statusAction = () => ({ label: 'Check again', handler: () => {} });
		const ctx = F.ctxWith(view.spec, {}, F.record({ session: { logged_in: false, action: 'expired_plan' },
			plugin: plug }));
		const notes = [];
		ctx.notice = (t, k) => { notes.push({ t: String(t), k }); return {}; };
		ctx.dismiss = () => {};
		ctx.refreshStatus = () => Promise.resolve();
		ctx.provListEl = El('div', { class: 'bw-accounts' });
		ctx.renderBand();
		await buttons(ctx._provRows[F.AID].wrap)['sign-out'].attrs.click(EV);
		// It asks first, like the Sign out of a usable session.
		assert.equal(view.rpcCalls.filter((c) => c.method === 'logout').length, 0, 'signed out before confirming');
		const walk = (n) => (n && typeof n === 'object')
			? [ n ].concat(...[].concat(n.children || []).map(walk)) : [];
		const modal = view.modals[view.modals.length - 1];
		const confirm = walk({ children: modal.children })
			.find((e) => e.attrs && e.attrs['data-bw-focus'] === 'sign-out-confirm');
		await confirm.attrs.click(EV);
		assert.deepEqual(view.rpcCalls.filter((c) => c.method === 'logout').map((c) => c.args), [ [ F.AID ] ]);
		assert.ok(notes.some((n) => n.k === kind), JSON.stringify(notes));
	}
});
