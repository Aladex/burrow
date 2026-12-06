// SPDX-License-Identifier: MIT
// The card's line on how the provider's API was last reached (status
// api_path): shown only when the uplink did not reach it and a tunnel of
// the provider carried the call. Executed against the real overview.js
// (see luci-harness.mjs) with a made-up provider (fixtures.mjs).
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findAllClass, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

const { spec } = loadView();
const NOW = () => Math.floor(Date.now() / 1000);

function facts(api_path) {
	const status = {
		instance: 'main', provider: F.PID, configured: true, enabled: true, state: 'connected',
		gateway: 'AC#1', endpoint: '192.0.2.10:51820', latest_handshake_seconds: 3, hop_mode: 'standard',
		api_path: api_path
	};
	const ctx = F.ctxWith(spec, { status });
	ctx.updateStatusBand();
	const out = {};
	findAllClass(ctx.stateEl, 'bw-fact').forEach((f) => { out[text(f.children[0])] = text(f.children[1]); });
	return out;
}

test('the API reached through this very tunnel: one line says so, and why', () => {
	assert.equal(facts({ path: 'tunnel', via: 'main', since: NOW() - 60 })['Provider API'],
		'through this tunnel; the uplink did not reach it');
});

test('through another tunnel of the provider: that one is named', () => {
	assert.equal(facts({ path: 'tunnel', via: 'work', since: NOW() - 60 })['Provider API'],
		'through the tunnel of work; the uplink did not reach it');
});

test('reached through the uplink, or not known: no line', () => {
	assert.equal(facts({ path: 'direct', via: null, since: NOW() - 60 })['Provider API'], undefined);
	// A record that still names the tunnel it last went through, the
	// uplink since back: the path decides, not the name.
	assert.equal(facts({ path: 'direct', via: 'main', since: NOW() - 60 })['Provider API'], undefined);
	assert.equal(facts(null)['Provider API'], undefined);
	assert.equal(facts(undefined)['Provider API'], undefined);
});
