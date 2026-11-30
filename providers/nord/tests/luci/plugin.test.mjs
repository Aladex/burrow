// SPDX-License-Identifier: MIT
// The NordVPN plugin inside the real page: loaded the way LuCI loads it,
// with the capabilities the provider module declares. What the user sees of
// Nord is asserted here: its hop modes and resolvers by name, no IPv6
// controls for a provider without IPv6, the entry country of a Double VPN
// server, and the note that signing out does not revoke the token.
//
// Run: node --test providers/nord/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text, findAllClass, htmlAssignments } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { nordPage, RELAYS } from './page.mjs';

function options(sel) {
	return sel.children.filter((o) => o && o.tag === 'option').map((o) => [ o.attrs.value, text(o) ]);
}
// The segments of the hop-mode control: the mode each one picks, its label.
function segments(seg) {
	return seg.children.filter((b) => b && b.tag === 'button')
		.map((b) => [ b.attrs['data-bw-focus'].replace(/^hop:/, ''), text(b) ]);
}

test('the plugin loads in the page and the provider is usable', async () => {
	const { ctx, page } = await nordPage();
	assert.ok(ctx.usable('nord'), 'the Nord plugin was refused: ' + ctx.prov('nord').pluginProblem);
	assert.equal(ctx.providerLabel('nord'), 'NordVPN');
	assert.match(text(ctx.provListEl), /NordVPN/);
	assert.deepEqual(htmlAssignments(page), [], 'nothing on the page may go through innerHTML');
});

test('the hop modes are named the way Nord names them', async () => {
	const { ctx } = await nordPage();
	assert.deepEqual(segments(ctx.hopSeg), [
		[ 'single', 'Standard' ], [ 'multihop', 'Double VPN' ], [ 'onion', 'Onion over VPN' ] ]);
	ctx.setHopMode('multihop');
	assert.match(text(ctx.hopNote), /enters through a server in one country/);
	ctx.setHopMode('onion');
	assert.match(text(ctx.hopNote), /Tor network/);
	ctx.setHopMode('single');
	assert.ok(ctx.hopNote.classList.contains('hidden'), 'Standard needs no explanation');
});

test('the resolvers are named, with their addresses', async () => {
	const { ctx } = await nordPage();
	assert.deepEqual(options(ctx.dnsSel), [
		[ 'off', 'Off: use the system resolver' ],
		[ 'standard', 'NordVPN resolvers inside the tunnel' ],
		[ 'threat', 'NordVPN Threat Protection, which blocks ads and malware' ]
	]);
	// The addresses of the selected one, on the line below the select.
	for (const [ id, addrs ] of [ [ 'standard', '103.86.96.100, 103.86.99.100' ],
		[ 'threat', '103.86.96.96, 103.86.99.99' ] ]) {
		ctx.dnsSel.value = id;
		ctx.dnsSel.attrs.change();
		assert.equal(text(ctx.dnsAddrs), 'Addresses: ' + addrs);
	}
	ctx.dnsSel.value = 'off';
	ctx.dnsSel.attrs.change();
	assert.ok(ctx.dnsAddrs.classList.contains('hidden'), 'the system resolver has no addresses to show');
});

test('a provider without IPv6 gets no IPv6 controls beyond Block and Off', async () => {
	const { ctx } = await nordPage({ instance: { auto_routing: '1', ipv6_mode: 'auto', require_ipv6: '1' } });
	assert.deepEqual(options(ctx.v6Sel).map((o) => o[0]), [ 'block', 'off' ]);
	assert.equal(ctx.v6Sel.value, 'block', 'a saved Automatic is shown as what it does here');
	assert.equal(ctx.v6Only, null, 'the IPv6 requirement is offered for a provider without IPv6');
	ctx.poolOpenPanel();
	assert.equal(findAllClass(ctx.poolPanel, 'bw-pool-v6only').length, 0, 'an IPv6-only filter in the picker');
	ctx.poolClosePanel();
	ctx.srvOpenPanel();
	await new Promise((r) => setTimeout(r, 0));
	assert.equal(findAllClass(ctx.srvPanel, 'bw-srv-v6').length, 0, 'an IPv6 badge on a server row');
	assert.equal(findAllClass(ctx.srvPanel, 'bw-feat').length, 0, 'feature filters for a provider with none');
});

test('a Double VPN server says where it enters; a single-hop one says nothing extra', async () => {
	const { ctx } = await nordPage();
	const api = { countryLabel: (c) => ctx.countryLabel(c) };
	const plugin = ctx.plugin('nord');
	assert.deepEqual(plugin.describeServer(RELAYS[1], api), [ 'via Sweden' ]);
	assert.deepEqual(plugin.describeServer(RELAYS[0], api), []);
});

test('an Onion over VPN tunnel says so on the status card', async () => {
	const { ctx } = await nordPage({ hop: 'onion' });
	ctx.status = Object.assign({}, ctx.status, { hop_mode: 'onion' });
	ctx.updateStatusBand();
	assert.match(text(ctx.stateEl), /through the Tor network/);
});

test('Nord has no settings, so its card carries none', async () => {
	const { ctx } = await nordPage();
	assert.equal(ctx.providerSettings('nord'), null);
	assert.equal(findAllClass(ctx.provListEl, 'bw-prov-settings').length, 0);
});

// ── signing out does not revoke the token ─────────────────────────────────

const NOTE = /removes the access token from this router only\. It stays valid at NordVPN until you revoke it in your Nord Account dashboard/;

test('the signed-in card says signing out does not revoke the token', async () => {
	const { ctx } = await nordPage();
	const card = findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'nord');
	assert.match(text(card), NOTE);
	assert.match(text(card), /Sign out/);
});

test('the sign-in form says it too', async () => {
	const { ctx, L } = await nordPage({ session: { logged_in: false, action: 'login' } });
	ctx.showLoginModal('nord', '');
	assert.match(text(ctx.loginBody), NOTE);
	assert.equal(L.modals[0].title, 'Sign in to NordVPN');
});

test('and the notice after signing out repeats it', async () => {
	const { ctx } = await nordPage({ rpc: { logout: { ok: true } } });
	await ctx.handleLogout('nord');
	const n = ctx._notices.find((x) => /Signed out of NordVPN/.test(x.text));
	assert.ok(n, 'no sign-out notice');
	assert.match(n.text, NOTE);
});

test('a provider without the note gets the plain sign-out notice', async () => {
	const { ctx } = await nordPage({ rpc: { logout: { ok: true } } });
	ctx.prov('nord').plugin = Object.assign(Object.create(ctx.plugin('nord')), { signOutNote: undefined });
	await ctx.handleLogout('nord');
	const n = ctx._notices.find((x) => /Signed out of NordVPN/.test(x.text));
	assert.doesNotMatch(n.text, NOTE);
});
