// SPDX-License-Identifier: MIT
// The Proton plugin's names for the transports the provider declares, as the
// page's Transport field and status card show them.
//
// Run: node --test providers/proton/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, findAllClass, text } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import * as F from '../../../../luci-app-burrow/tests/fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const here = dirname(fileURLToPath(import.meta.url));
const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/proton.js');
// providers/proton/files/.../proton.uc, as rpcd sends it.
const CAPS = {
	login: 'browser_srp',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true },
		{ id: 'secure_core', entry: 'fixed', ipv6: false },
		{ id: 'tor', entry: 'none', ipv6: false } ],
	transports: [ { id: 'tls', mode: 'proton-tls' }, { id: 'tcp', mode: 'proton-tcp' } ],
	ipv6: 'per_server', dns: [ { id: 'standard', v4: [ '10.2.0.1' ] } ], device_limit: null,
	key_source: 'provider', servers_need_login: true, features: [], options: []
};

function page(instance) {
	const view = loadView({ uci: { burrow: { proton1: { '.type': 'account', provider: 'proton', label: 'Proton VPN' },
		main: Object.assign({ '.type': 'instance', account: 'proton1' }, instance || {}) } } });
	const rec = F.record({ id: 'proton', name: 'Proton VPN', caps: CAPS, plugin: view.loadPlugin(PLUGIN) });
	const ctx = F.ctxWith(view.spec, { locations: F.tree([]), locationsFor: 'proton' }, rec);
	return { ctx, form: ctx.buildConnection() };
}

function find(node, id) {
	if (Array.isArray(node))
		return node.map((c) => find(c, id)).filter(Boolean)[0] || null;
	if (!node || typeof node !== 'object')
		return null;
	return (node.attrs && node.attrs.id === id) ? node : find(node.children, id);
}

test('the transports are named Stealth (TLS) and TCP, offered in every hop mode', () => {
	const { ctx, form } = page();
	const select = find(form, 'bw-transport');
	const options = () => select.children.map((o) => [ o.attrs.value, text(o), o.disabled === true ]);
	for (const mode of [ 'standard', 'secure_core', 'tor' ]) {
		ctx.setHopMode(mode);
		assert.deepEqual(options(), [ [ 'udp', 'UDP', false ], [ 'tls', 'Stealth (TLS)', false ],
			[ 'tcp', 'TCP', false ] ], mode);
	}
});

test('the status card uses the same names', () => {
	const { ctx } = page({ transport: 'tls' });
	ctx.status = { provider: 'proton', account: 'proton1', instance: 'main', configured: true, enabled: true,
		state: 'connected', transport: 'tls', relay: { running: true, device: 'eth1', error: null } };
	ctx.updateStatusBand();
	const fact = findAllClass(ctx.stateEl, 'bw-fact').filter((f) => text(f.children[0]) === 'Transport')[0];
	assert.equal(fact && text(fact.children[1]), 'Stealth (TLS)');
});
