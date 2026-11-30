// SPDX-License-Identifier: MIT
// What the view renders for IPv6, executed against the real overview.js
// (see luci-harness.mjs) with a made-up provider (fixtures.mjs).
//
// These assert rendered text rather than delivered fields on purpose. The
// reply to a click is seen only by whoever was watching the screen at that
// moment; a page reload, the five-second poll and a background rotation all
// rebuild the page from status alone, and those are the normal case. So
// anything the user must see has to be derivable from status and actually
// drawn.
//
// What IPv6 controls exist at all comes from the provider's capabilities:
// `ipv6` ('none' | 'per_server' | 'all') and each hop mode's `ipv6` flag.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findAllClass, findOneClass, text, El } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

const { spec } = loadView();

// The status an instance is in after the requirement could not be met: the
// peer is gone, so nothing is connected and no server is stamped.
function refusedStatus(over) {
	const ipv6 = Object.assign({
		mode: 'auto', active: false, gateway_ipv6: false,
		reason: 'ipv6_required_unavailable',
		require_ipv6: true, require_ipv6_active: true,
		required_cause: 'no_gateway'
	}, (over || {}).ipv6 || {});
	const routing = Object.assign({ mode: 'steered', killswitch: false },
		(over || {}).routing || {});
	return Object.assign({
		instance: 'main', provider: F.PID, configured: true, enabled: true,
		state: 'disconnected', gateway: null, endpoint: null,
		latest_handshake_seconds: null, hop_mode: 'standard'
	}, over, { ipv6, routing });
}

// What the card says in prose. The IPv6 findings are sentences rather than
// facts, because acting on them depends on the wording, so they keep their
// own note lines.
function band(status) {
	const ctx = F.ctxWith(spec, { status });
	ctx.updateStatusBand();
	return findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' | ');
}

// ── the exposure has to come from status ─────────────────────────────────

test('the card warns that steered traffic is on the internet provider when the kill switch is off',
	() => {
		const sub = band(refusedStatus());
		// The two halves are one situation: IPv6 was required and unavailable
		// so the tunnel is down, and those networks are now unprotected.
		assert.match(sub, /internet provider/i,
			'the card never says the steered networks are on the internet provider: ' + sub);
		assert.match(sub, /kill switch/i,
			'the card never advises the kill switch: ' + sub);
	});

test('with the kill switch on the card does not claim an exposure', () => {
	const sub = band(refusedStatus({ routing: { killswitch: true } }));
	assert.doesNotMatch(sub, /internet provider/i,
		'the card claims an exposure the kill switch is preventing: ' + sub);
	// The existing line already covers the consequence of the kill switch.
	assert.match(sub, /kill switch is blocking/i, sub);
});

test('a connected tunnel with IPv6 working says nothing about an exposure', () => {
	// "IPv6 is working" is a fact, a labelled pair. The exposure sentences
	// stay in the notes, and there must be none of them here.
	const status = refusedStatus({
		state: 'connected', gateway: 'AC#1', latest_handshake_seconds: 3,
		ipv6: { active: true, gateway_ipv6: true, reason: null, required_cause: null }
	});
	const ctx = F.ctxWith(spec, { status });
	ctx.updateStatusBand();
	const ipv6Fact = findAllClass(ctx.stateEl, 'bw-fact')
		.filter((f) => text(f.children[0]) === 'IPv6').map((f) => text(f.children[1]));
	assert.deepEqual(ipv6Fact, [ 'through the tunnel' ]);
	const sub = findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' | ');
	assert.doesNotMatch(sub, /internet provider/i, sub);
	assert.doesNotMatch(sub, /kill switch/i, sub);
});

test('auto_routing does not get the steered-network warning', () => {
	// With auto_routing the requirement is inactive and there are no steered
	// networks to be exposed, so the sentence would be false.
	const sub = band(refusedStatus({
		routing: { mode: 'auto', killswitch: false },
		ipv6: { require_ipv6_active: false, reason: 'auto_routing',
			required_cause: null }
	}));
	assert.doesNotMatch(sub, /internet provider/i, sub);
});

test('the exposure sentence is for steered routing only', () => {
	// Status cannot currently produce "requirement unmet" together with
	// auto_routing, so this is asserted at the method boundary: the sentence
	// names steered traffic, and said about a routed-everything instance it
	// would be untrue.
	const ctx = F.ctxWith(spec, {});
	const unmet = ctx.ipv6Unmet(refusedStatus({
		routing: { mode: 'auto', killswitch: false }
	}));
	assert.equal(unmet.exposed, false,
		'an instance with no steered networks is reported as exposing them');
	assert.equal(unmet.exposure, null, 'and is given the warning anyway');
});

// ── one reason, three situations ─────────────────────────────────────────

test('no eligible server says the locations have none', () => {
	const sub = band(refusedStatus({ ipv6: { required_cause: 'no_gateway' } }));
	assert.match(sub, /IPv6 is required/, sub);
	assert.match(sub, /support|forward/i, sub);
});

test('unreachable servers are not blamed on the locations', () => {
	const sub = band(refusedStatus({ ipv6: { required_cause: 'unreachable' } }));
	// The servers here do forward IPv6; they were merely unreachable, and
	// retrying may simply work. Wrong advice is worse than none.
	assert.match(sub, /could not be reached|unreachable/i,
		'an unreachable-server refusal is worded as if none existed: ' + sub);
	assert.doesNotMatch(sub, /no server in these|no gateway/i,
		'it still claims the locations have no IPv6 server: ' + sub);
});

test('a pinned server without IPv6 is named as the pin', () => {
	const sub = band(refusedStatus({ ipv6: { required_cause: 'pinned' } }));
	assert.match(sub, /pinned/i,
		'a pinned non-IPv6 server is reported as a location problem: ' + sub);
	assert.doesNotMatch(sub, /no server in these|no gateway/i, sub);
});

test('an unknown cause still says the requirement is why', () => {
	// A router that has never connected has no cause stamped; the card must
	// still explain itself rather than fall silent.
	const sub = band(refusedStatus({ ipv6: { required_cause: null } }));
	assert.match(sub, /IPv6 is required/, sub);
});

// ── the routing note, for the reader at Save time ────────────────────────

function noteFor(status) {
	const ctx = routingCtx({
		status,
		autoRouting: { checked: status.routing.mode === 'auto' },
		ksBox: { checked: !!status.routing.killswitch },
		v6Only: { checked: true, disabled: false },
		refs: { routing_table: { value: 'main' } }
	});
	ctx.v6Sel.value = status.ipv6.mode;
	ctx.onRoutingToggle(true);
	return ctx.v6Note.textContent || '';
}

test('the routing note distinguishes unreachable from unsupported', () => {
	const none = noteFor(refusedStatus({ ipv6: { required_cause: 'no_gateway' } }));
	assert.match(none, /IPv6/, none);
	const unreach = noteFor(refusedStatus({ ipv6: { required_cause: 'unreachable' } }));
	assert.doesNotMatch(unreach, /widen|Add a location/i,
		'the note tells the user to widen locations that were not the problem: ' + unreach);
	assert.match(unreach, /could not be reached|unreachable|again/i, unreach);
});

// ── inert 'auto': the page must say why, and the save must agree ─────────
// The backend (require_ipv6_active) treats 'auto' as inert when
// auto_routing is on, when no source network is steered, or when there is no
// routing table to steer into. Each condition has a different fix, so the
// wording names the one that applies, and what is stored matches what the
// control shows.

// A context standing in the traffic-routing panel mid-edit, with a stable
// auto option record so its disabled flag can be asserted afterwards.
function routingCtx(over, rec) {
	const autoOpt = { disabled: false };
	const state = Object.assign({
		status: { provider: F.PID, account: F.AID },
		autoRouting: { checked: false },
		ksBox: { checked: false },
		v6Sel: { value: 'auto',
			querySelector: (sel) => (sel === 'option[value="auto"]' ? autoOpt : null) },
		v6Note: El('div', { class: 'hidden' }),
		v6Warn: El('div', { class: 'hidden' }),
		v6Only: { checked: false, disabled: false },
		v6OnlyNote: El('div', { class: 'hidden' }),
		v6Row: El('div', {}),
		v6OnlyRow: El('div', {}),
		ksRow: El('div', {}),
		steerRow: El('div', {}),
		steerBoxes: { guest: { checked: true } },
		refs: { routing_table: { value: 'burrow' } },
		hopValue: 'standard',
		_serverChosen: '',
		srvRenderTrigger: () => {}, srvRenderPanel: () => {}
	}, over);
	const ctx = F.ctxWith(spec, state, rec);
	ctx.autoOpt = autoOpt;
	return ctx;
}

// A context far enough through collectIntoUci to store the routing block.
function saveCtx(spec2, over) {
	return F.ctxWith(spec2, Object.assign({
		refs: {},
		autoRouting: { checked: false },
		ksBox: { checked: false },
		v6Sel: { value: 'auto' },
		v6Only: { checked: false },
		dnsSel: { value: 'off' },
		steerBoxes: { guest: { checked: true } },
		hopValue: 'standard',
		poolEntries: [],
		_serverChosen: ''
	}, over));
}

test('a save with no steered network stores the block the control was forced to show', () => {
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith() });
	const ctx = saveCtx(spec2, { steerBoxes: { guest: { checked: false } } });
	ctx.collectIntoUci();
	assert.equal(uciData.burrow.main.ipv6_mode, 'block',
		"'auto' with nothing steered is inert in the backend, so storing it silently would leave the page claiming Automatic");
});

test('unticking the last steered network forces the control to Block and says why', () => {
	const ctx = routingCtx({ steerBoxes: { guest: { checked: false } } });
	ctx.onRoutingToggle();
	assert.equal(ctx.v6Sel.value, 'block',
		'the control still offers the Automatic the save would have to rewrite');
	assert.equal(ctx.autoOpt.disabled, true,
		'Automatic stays selectable where it cannot apply');
	const warn = (ctx._notices || []).find((n) => n.kind === 'warning');
	assert.ok(warn, 'the rewrite of the user\'s mode happens with no word about it');
	assert.match(warn.text, /steered network/i,
		'the warning does not name the condition: ' + warn.text);
});

test('a missing routing table is named as the reason, and the mode is not rewritten', () => {
	const ctx = routingCtx({ refs: { routing_table: { value: '' } } });
	ctx.onRoutingToggle(true);
	const note = ctx.v6Note.textContent || '';
	assert.match(note, /routing table/i,
		'the note never says which condition defeats Automatic: ' + note);
	assert.match(note, /Advanced/i,
		'the fix differs per condition, so the note must point at it: ' + note);
	assert.ok(!ctx.v6Note.classList.contains('hidden'),
		'the note is rendered but kept hidden');
	assert.equal(ctx.v6Sel.value, 'auto',
		'the save fills the table from the interface name, so the mode must survive');
	assert.equal(ctx.autoOpt.disabled, false,
		'Automatic is disabled over a condition the save itself cures');
});

test('with steering in place Automatic stays offered, shown and saved', () => {
	const ctx = routingCtx();
	ctx.onRoutingToggle(true);
	assert.equal(ctx.v6Sel.value, 'auto',
		'the force-to-Block reached a mode the backend would honour');
	assert.equal(ctx.autoOpt.disabled, false,
		'Automatic is disabled although steering would carry it');
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith() });
	saveCtx(spec2).collectIntoUci();
	assert.equal(uciData.burrow.main.ipv6_mode, 'auto',
		'the save rewrote a mode the backend would honour');
});

test('auto_routing still stores the block an Automatic selection behaves as', () => {
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith() });
	saveCtx(spec2, { autoRouting: { checked: true } }).collectIntoUci();
	assert.equal(uciData.burrow.main.ipv6_mode, 'block',
		'the auto_routing rewrite regressed');
});

// The routing section built for a provider, and its rows by title.
function routingSection(capsOver, uciOpts) {
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith(uciOpts || {}) });
	const rec = F.record({ caps: F.caps(capsOver || {}) });
	const ctx = F.ctxWith(spec2, {
		status: { provider: F.PID, routing: { mode: 'steered', networks: [ 'guest' ] } },
		srvRenderTrigger: () => {}, srvRenderPanel: () => {}
	}, rec);
	const node = ctx.buildRoutingSection();
	const rowTitled = (title) => findAllClass(node, 'cbi-value').find((r) => {
		const t = findOneClass(r, 'cbi-value-title');
		return t && text(t) === title;
	});
	return { ctx, node, rowTitled, uciData };
}

test('the IPv6 description says what the default is and why', () => {
	const { rowTitled } = routingSection();
	const v6row = rowTitled('IPv6');
	assert.ok(v6row, 'the routing section renders no IPv6 row');
	// The row holds note and warning divs in the same class; the description
	// is the one that actually says something.
	const desc = findAllClass(v6row, 'cbi-value-description')
		.map(text).filter(Boolean).join(' ');
	assert.match(desc, /default/i,
		'the description never says Block is the shipped default: ' + desc);
	assert.match(desc, /block/i,
		'the description never names the default mode: ' + desc);
});

// A saved 'auto' with auto_routing off and no source_network is a supported
// legacy configuration. Building the page normalizes the selector to Block
// and hides the IPv6 row, so unless initialization itself says something,
// the later save writes Block without a word.
test('normalizing a saved Automatic during initialization is announced, and the save agrees', () => {
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith({
		ipv6_mode: 'auto', auto_routing: '0' }) });
	const ctx = F.ctxWith(spec2, {
		status: { provider: F.PID, routing: { mode: 'steered', networks: [ 'guest' ] } },
		refs: {},
		srvRenderTrigger: () => {}, srvRenderPanel: () => {}
	});
	ctx.buildRoutingSection();
	assert.equal(ctx.v6Sel.value, 'block',
		'the selector is not normalized to what the save will store');
	assert.ok(ctx.v6Row.classList.contains('hidden'),
		'the IPv6 row should stay hidden while nothing is steered');
	const warn = (ctx._notices || []).find((n) => n.kind === 'warning');
	assert.ok(warn,
		'the saved Automatic is silently downgraded on page load: no note (row hidden), no notice');
	assert.match(warn.text, /steered network/i,
		'the notice does not name the condition: ' + warn.text);
	ctx.collectIntoUci();
	assert.equal(uciData.burrow.main.ipv6_mode, 'block',
		'the save stores something other than what the control was showing');
});

test('routed-everything mode disables Automatic, and the save stores Block', () => {
	const ctx = routingCtx({ autoRouting: { checked: true } });
	ctx.onRoutingToggle(true);
	assert.equal(ctx.autoOpt.disabled, true,
		'Automatic stays selectable while all LAN traffic goes through the VPN');
	assert.equal(ctx.v6Sel.value, 'block',
		'the control still shows the Automatic the collector rewrites');
	const note = ctx.v6Note.textContent || '';
	assert.match(note, /LAN traffic/i,
		'the note does not name the auto_routing condition: ' + note);
	assert.ok(!ctx.v6Note.classList.contains('hidden'),
		'the note is rendered but kept hidden');
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith() });
	saveCtx(spec2, { autoRouting: { checked: true } }).collectIntoUci();
	assert.equal(uciData.burrow.main.ipv6_mode, 'block',
		'the save stores something other than what the control was showing');
});

test('saving steering with an empty table fills it from the interface, field included', () => {
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith() });
	const tableField = { value: '' };
	saveCtx(spec2, {
		refs: { routing_table: tableField, interface: { value: 'pv_guest' } }
	}).collectIntoUci();
	assert.equal(uciData.burrow.main.routing_table, 'pv_guest',
		'Automatic is saved while the routing table it needs is absent');
	assert.equal(tableField.value, 'pv_guest',
		'the Advanced field keeps showing an empty table the save replaced');
	assert.equal(uciData.burrow.main.ipv6_mode, 'auto',
		'Automatic must survive: with the table filled, the backend honours it');
	assert.deepEqual(uciData.burrow.main.source_network, [ 'guest' ],
		'the steered network the table was filled for is not stored');
});

// ── the controls come from the provider's capabilities ───────────────────

const v6Values = (ctx) => ctx.v6Sel.children.filter((o) => o && o.tag === 'option')
	.map((o) => o.attrs.value);

test('a provider without IPv6 offers only Block and Off, and no requirement', () => {
	const { ctx, node, rowTitled } = routingSection({ ipv6: 'none' });
	assert.deepEqual(v6Values(ctx), [ 'block', 'off' ],
		'Automatic is offered for a provider that carries no IPv6 at all');
	assert.equal(ctx.v6Only, null, 'the requirement control exists for a provider without IPv6');
	assert.doesNotMatch(text(node), /Only use servers that forward IPv6/,
		'the requirement row is rendered for a provider without IPv6');
	assert.match(findAllClass(rowTitled('IPv6'), 'cbi-value-description').map(text).join(' '),
		/does not carry IPv6/, 'the description does not say why Automatic is missing');
});

test('a saved Automatic for a provider without IPv6 is shown as Block', () => {
	const { ctx } = routingSection({ ipv6: 'none' }, {
		ipv6_mode: 'auto', source_network: [ 'guest' ], routing_table: 'burrow' });
	assert.equal(ctx.v6Sel.value, 'block');
});

test('a provider with IPv6 everywhere offers Automatic but no requirement', () => {
	const { ctx, node } = routingSection({ ipv6: 'all' });
	assert.deepEqual(v6Values(ctx), [ 'block', 'auto', 'off' ]);
	assert.equal(ctx.v6Only, null,
		'requiring IPv6 would filter nothing when every server has it');
	assert.doesNotMatch(text(node), /Only use servers that forward IPv6/);
});

test('a per-server provider offers Automatic and the requirement', () => {
	const { ctx, node } = routingSection({ ipv6: 'per_server' });
	assert.deepEqual(v6Values(ctx), [ 'block', 'auto', 'off' ]);
	assert.ok(ctx.v6Only, 'the requirement control is missing where it applies');
	assert.match(text(node), /Only use servers that forward IPv6/);
});

// The server panel's rows for one IPv6 server under ipv6_mode 'auto'.
function serverRows(capsOver) {
	const rec = F.record({ caps: F.caps(capsOver || {}) });
	const ctx = F.ctxWith(spec, {
		hopValue: 'standard', _serverChosen: '',
		v6Sel: { value: 'auto' },
		_serverData: { relays: [ { id: 'AC#1', name: 'AC#1', country: 'nl', city: 'Amsterdam',
			load: 10, hop_modes: [ 'standard' ], ipv6: true } ] },
		_srvListEl: El('div', {}), _srvExp: { nl: true }
	}, rec);
	ctx.srvRenderList();
	return ctx._srvListEl;
}

test('the per-server IPv6 badge is drawn only where the answer differs per server', () => {
	assert.equal(findAllClass(serverRows({ ipv6: 'per_server' }), 'bw-srv-v6').length, 1,
		'the badge is missing where it is the one thing telling servers apart');
	assert.equal(findAllClass(serverRows({ ipv6: 'all' }), 'bw-srv-v6').length, 0,
		'with IPv6 on every server the badge says nothing');
	assert.equal(findAllClass(serverRows({ ipv6: 'none' }), 'bw-srv-v6').length, 0,
		'a provider without IPv6 has no IPv6 server to label');
});

test('in a hop mode without IPv6 the requirement says why it is off, in the plugin\'s words', () => {
	const ctx = routingCtx({ hopValue: 'double' });
	ctx.onRoutingToggle(true);
	assert.equal(ctx.v6Only.disabled, true,
		'the requirement stays usable in a mode that cannot carry IPv6');
	assert.match(ctx.v6OnlyNote.textContent, /No Double server forwards IPv6/,
		'the reason does not name the hop mode as the plugin labels it: ' + ctx.v6OnlyNote.textContent);
	assert.ok(!ctx.v6OnlyNote.classList.contains('hidden'));
});

test('a hop mode with IPv6 leaves the requirement usable', () => {
	const ctx = routingCtx({ hopValue: 'standard' });
	ctx.onRoutingToggle(true);
	assert.equal(ctx.v6Only.disabled, false);
	assert.equal(ctx.v6OnlyNote.textContent, '');
});

// ── the clients are not on the new address the instant the rules exist ──
//
// A client that missed the router advertisement carrying the switch keeps
// its old address until the next one. The backend forces an advertisement
// and reports, for a few minutes afterwards, that the clients are moving.

test('the card says the clients are moving while they still are', () => {
	const ctx = F.ctxWith(spec, { status: refusedStatus({
		state: 'connected', gateway: 'AC#1', latest_handshake_seconds: 3,
		ipv6: { active: true, gateway_ipv6: true, reason: null,
			required_cause: null, clients_settling: true }
	}) });
	ctx.updateStatusBand();
	const notes = findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' ');
	assert.match(notes, /moving to the tunnel address/i, notes);
});

test('and stops saying it once they have', () => {
	const ctx = F.ctxWith(spec, { status: refusedStatus({
		state: 'connected', gateway: 'AC#1', latest_handshake_seconds: 3,
		ipv6: { active: true, gateway_ipv6: true, reason: null,
			required_cause: null, clients_settling: false }
	}) });
	ctx.updateStatusBand();
	const notes = findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' ');
	assert.doesNotMatch(notes, /moving to the tunnel address/i, notes);
});

test('it is never said while IPv6 is not on the tunnel', () => {
	// The backend already refuses to set it in that case; the page must not
	// reintroduce it by reading the flag on its own.
	const ctx = F.ctxWith(spec, { status: refusedStatus({
		ipv6: { active: false, clients_settling: true }
	}) });
	ctx.updateStatusBand();
	const notes = findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' ');
	assert.doesNotMatch(notes, /moving to the tunnel address/i, notes);
});
