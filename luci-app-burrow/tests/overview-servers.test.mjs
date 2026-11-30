// SPDX-License-Identifier: MIT
// The server list can arrive in pages: one ubus message cannot carry a
// country the size of the United States, and rpcd died trying. These run the
// real refreshServerList() against fake `servers` methods that answer the way
// the rpcd module does (the whole list when no offset is sent and it fits, a
// `paged` refusal when it does not, pages when an offset is sent) and check
// that the view ends up with the whole selection or, when it cannot get it,
// says so and leaves the pin alone. The panel's rows, badges and view filters
// follow what the provider declares.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, findOneClass, findAllClass, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

function relays(n, prefix) {
	const out = [];
	for (let i = 0; i < n; i++)
		out.push({ id: `${prefix || 'US'}#${i}`, name: `${prefix || 'US'}#${i}`,
			country: 'us', city: 'Chicago', city_code: 'us-chicago', load: i % 100,
			hop_modes: [ 'standard' ], ipv6: false, features: [] });
	return out;
}

const TOO_LARGE = { error: 'too many servers for one reply: reload the page', paged: true,
	available: true };

// A current backend over `lists[generation]`, paging by `size`. `genAt(n)`
// says which cache answers the n-th call, so a test can replace the cache in
// the middle of a walk.
function pagedServers(lists, size, genAt) {
	let calls = 0;
	return (_provider, _locations, _hop, offset) => {
		const gen = genAt ? genAt(calls) : 'g1';
		calls++;
		const all = lists[gen];
		if (offset === undefined)
			return all.length > size ? TOO_LARGE : { relays: all.slice(), available: true };
		const start = Math.min(Math.max(offset | 0, 0), all.length);
		const page = { relays: all.slice(start, start + size), total: all.length,
			offset: start, available: true, generation: gen };
		if (start + size < all.length)
			page.next = start + size;
		return page;
	};
}

function srvCtx(servers, state, uci, rec) {
	const loaded = loadView({ rpc: { servers }, uci: uci || F.uciWith() });
	const ctx = F.ctxWith(loaded.spec, Object.assign({
		srvTrigger: El('button', { class: 'cbi-button bw-srv-trigger' }),
		catalogue: [ 'us' ], _serversReq: 0, _building: false,
		_serverChosen: '', _srvOpen: false, _serverData: null
	}, state), rec);
	// The countries the list is asked for: every one with servers of the mode
	// (a specific server is chosen from the whole catalogue).
	ctx.filteredCountries = () => ctx.catalogue.map((code) => ({ code }));
	// Rendering and rotation gating are covered elsewhere; here only the data
	// the list is built from matters.
	ctx.srvRenderTrigger = () => {};
	ctx.srvRenderPanel = () => {};
	ctx.updateRotationAvailability = () => {};
	ctx.hopMode = () => 'standard';
	ctx.requireV6Active = () => false;
	ctx.dirty = 0;
	ctx.markDirty = () => { ctx.dirty++; };
	return { ctx, calls: () => loaded.rpcCalls.filter((c) => c.method === 'servers') };
}

const PIN = F.uciWith({ fixed_server: 'US#2400' });

// The page's own first load runs while the form is being built, so it is not
// a user edit and never drops the persisted pin.
async function initialLoad(ctx) {
	ctx._building = true;
	await ctx.refreshServerList();
	ctx._building = false;
}
const names = (list) => list.map((r) => r.name);

test('a selection too large for one reply is fetched page by page', async () => {
	const all = relays(2500);
	const { ctx, calls } = srvCtx(pagedServers({ g1: all }, 1000));
	await ctx.refreshServerList();
	assert.deepEqual(names(ctx._serverData.relays), names(all),
		'only part of the selection made it into the list');
	assert.deepEqual(calls().map((c) => c.args[3]), [ undefined, 0, 1000, 2000 ],
		'asked unpaged first, then by the offset each page named');
	assert.deepEqual(calls()[1].args.slice(0, 3), [ 'acme1', [ 'us' ], 'standard' ],
		'the walk asks the instance\'s provider for the selection and mode');
	assert.equal(ctx._serverError, null);
});

test('a selection that fits costs a single unpaged call', async () => {
	const { ctx, calls } = srvCtx(pagedServers({ g1: relays(5) }, 1000));
	await ctx.refreshServerList();
	assert.equal(ctx._serverData.relays.length, 5);
	assert.deepEqual(calls().map((c) => c.args[3]), [ undefined ]);
	assert.equal(calls()[0].args[0], 'acme1', 'the list is asked of the instance\'s account');
});

test('a backend that refuses an offset still delivers a list that fits', async () => {
	// rpcd refuses an argument a method did not declare, and LuCI hands the
	// refusal over as the bare status number. The view's first call carries
	// no offset, which is the call such a backend answers with the whole list.
	const all = relays(40);
	const old = (_p, _l, _h, offset) => offset !== undefined ? 2 : { relays: all.slice(), available: true };
	const { ctx, calls } = srvCtx(old, { _serverChosen: 'US#30' },
		F.uciWith({ fixed_server: 'US#30' }));
	await ctx.refreshServerList();
	assert.deepEqual(names(ctx._serverData.relays), names(all));
	assert.equal(calls().length, 1);
	assert.equal(ctx._serverChosen, 'US#30');
});

test('a pin on a later page is not taken for an unreachable one', async () => {
	// The pin check looks the server up in the list. Judged against the first
	// page alone, a valid pin further down would be dropped the moment the
	// user touched the locations.
	const { ctx } = srvCtx(pagedServers({ g1: relays(2500) }, 1000),
		{ _serverChosen: 'US#2400' }, PIN);
	await ctx.refreshServerList();
	assert.equal(ctx._serverChosen, 'US#2400', 'the pin was dropped');
	assert.equal(ctx.dirty, 0);
});

test('a pin saved as one of a server\'s aliases is still found', async () => {
	// The backend accepts a pin by id or by alias (a provider's per-server
	// domain, say), so the page must not take an alias for an unreachable pin.
	const all = relays(5);
	all[3].aliases = [ 'node-us-3.example' ];
	const { ctx } = srvCtx(pagedServers({ g1: all }, 1000),
		{ _serverChosen: 'node-us-3.example' }, F.uciWith({ fixed_server: 'node-us-3.example' }));
	await ctx.refreshServerList();
	assert.equal(ctx._serverChosen, 'node-us-3.example', 'the alias pin was dropped');
	assert.equal(ctx.dirty, 0);
	assert.equal(ctx.srvRelayByHost('node-us-3.example').id, 'US#3');
	assert.ok(ctx.srvChosenOfferable());
});

test('a cache replaced mid-walk restarts the walk instead of mixing two lists', async () => {
	const lists = { g1: relays(2500, 'OLD'), g2: relays(1800, 'NEW') };
	const { ctx, calls } = srvCtx(pagedServers(lists, 1000, (n) => n < 2 ? 'g1' : 'g2'));
	await ctx.refreshServerList();
	assert.deepEqual(names(ctx._serverData.relays), names(lists.g2));
	assert.deepEqual(calls().map((c) => c.args[3]), [ undefined, 0, 1000, 0, 1000 ]);
});

test('a cache replaced within the same second is still told apart', async () => {
	// A,B,C,D replaced by X,A,B,C,D between two pages, both stamped in the
	// same second. Spliced by offset that reads A,B,B,C,D. The backend names
	// each publication by its generation, not its timestamp, and the view
	// compares that.
	const mk = (ns) => ns.map((n) => ({ id: n, name: n }));
	const lists = { g1: mk([ 'A', 'B', 'C', 'D' ]), g2: mk([ 'X', 'A', 'B', 'C', 'D' ]) };
	const base = pagedServers(lists, 2, (n) => n < 2 ? 'g1' : 'g2');
	const sameSecond = (p, l, h, o) => {
		const r = base(p, l, h, o);
		if (r.relays && o !== undefined)
			r.cached_at_epoch = 1;      // what a timestamp comparison would have read
		return r;
	};
	const { ctx } = srvCtx(sameSecond);
	await ctx.refreshServerList();
	assert.deepEqual(names(ctx._serverData.relays), [ 'X', 'A', 'B', 'C', 'D' ]);
});

test('a list that never settles is an error, and the pin survives it', async () => {
	// Every call answers from another cache. After a few restarts the view
	// gives up, and giving up must not look like success: the partial list
	// says nothing about which servers exist, and the reachability check would
	// drop a pin it simply has not seen yet.
	let n = 0, flap = false;
	const before = relays(3);
	const flapping = (_p, _l, _h, offset) => {
		n++;
		if (!flap)
			return { relays: before.slice(), available: true };
		if (offset === undefined)
			return TOO_LARGE;
		const o = offset | 0;
		return { relays: relays(3000).slice(o, o + 1000), total: 3000, offset: o,
			next: o + 1000 < 3000 ? o + 1000 : undefined, available: true,
			generation: 'g' + n };
	};
	const { ctx } = srvCtx(flapping, { _serverChosen: 'US#2400' }, PIN);
	await initialLoad(ctx);
	flap = true;
	n = 0;
	await ctx.refreshServerList();
	assert.ok(n < 20, `the walk made ${n} calls`);
	assert.equal(ctx._serverChosen, 'US#2400', 'the pin was dropped');
	assert.equal(ctx.dirty, 0, 'a failed load changed the configuration');
	assert.deepEqual(names(ctx._serverData.relays), names(before),
		'the last complete list for the same selection was not kept');
	assert.equal(typeof ctx._serverError, 'string');
});

test('a page that does not advance is an error, not the end of the list', async () => {
	let n = 0;
	const stuck = (_p, _l, _h, offset) => {
		n++;
		if (offset === undefined)
			return TOO_LARGE;
		return { relays: relays(3), total: 9, offset: offset | 0, next: offset | 0,
			available: true, generation: 'g1' };
	};
	const { ctx } = srvCtx(stuck, { _serverChosen: 'US#2400' }, PIN);
	await ctx.refreshServerList();
	assert.equal(n, 2);
	assert.equal(ctx._serverData, null, 'a partial list was published');
	assert.equal(ctx._serverChosen, 'US#2400');
	assert.equal(typeof ctx._serverError, 'string');
});

test('pages that add up to less than their total are an error', async () => {
	const short = (_p, _l, _h, offset) => offset === undefined ? TOO_LARGE
		: { relays: relays(4), total: 5, offset: 0, available: true, generation: 'g1' };
	const { ctx } = srvCtx(short, { _serverChosen: 'US#2400' }, PIN);
	await ctx.refreshServerList();
	assert.equal(ctx._serverData, null);
	assert.equal(ctx._serverChosen, 'US#2400');
	assert.equal(typeof ctx._serverError, 'string');
});

test('an error from the backend is shown, and the pin survives it', async () => {
	const refusing = () => ({ error: 'server entry 3 is too large to send', available: true });
	const { ctx } = srvCtx(refusing, { _serverChosen: 'US#2400' }, PIN);
	await ctx.refreshServerList();
	assert.match(ctx._serverError, /server entry 3 is too large to send/);
	assert.equal(ctx._serverChosen, 'US#2400');
	assert.equal(ctx.dirty, 0);
});

test('a call that failed in ubus says which status it got', async () => {
	// LuCI resolves a failed call with the bare status code when no data came
	// back, so the number is all there is to tell the user: 6 is
	// UBUS_STATUS_PERMISSION_DENIED, for one.
	const { ctx } = srvCtx(() => 6, { _serverChosen: 'US#2400' }, PIN);
	await ctx.refreshServerList();
	assert.match(ctx._serverError, /ubus code 6/);
	assert.equal(ctx._serverChosen, 'US#2400');
});

test('a failed later page keeps the last complete list for the same selection', async () => {
	let fail = false;
	const before = relays(2);
	const failing = (_p, _l, _h, offset) => {
		if (!fail)
			return { relays: before.slice(), available: true };
		if (offset === undefined)
			return TOO_LARGE;
		if (offset > 0)
			return Promise.reject(new Error('page unavailable'));
		return { relays: relays(1000), total: 2000, offset: 0, next: 1000,
			available: true, generation: 'g1' };
	};
	const { ctx } = srvCtx(failing, { _serverChosen: 'US#1500' },
		F.uciWith({ fixed_server: 'US#1500' }));
	await initialLoad(ctx);
	fail = true;
	await ctx.refreshServerList();
	assert.deepEqual(names(ctx._serverData.relays), names(before));
	assert.equal(ctx._serverChosen, 'US#1500');
	assert.match(ctx._serverError, /page unavailable/);
});

// A retained list belongs to the selection that produced it (provider,
// locations and hop mode). After the user changes the selection and the new
// list fails to load, the old servers must not stay on offer: picking one
// stores it as fixed_server, and the backend resolves that name across the
// whole cache, so the next connection would go to the old location.
function relaysIn(cc, n, extra) {
	const out = [];
	for (let i = 0; i < n; i++)
		out.push(Object.assign({ id: `${cc.toUpperCase()}#${i}`, name: `${cc.toUpperCase()}#${i}`,
			country: cc, city: 'Somewhere', load: 10 + i, hop_modes: [ 'standard' ],
			ipv6: false, features: [] }, extra ? extra(i) : {}));
	return out;
}

// Every branch of the chooser's tree open, so every server row is drawn.
function expandAll(ctx) {
	ctx._srvExp = {};
	for (const c of ctx.skTree(ctx)) {
		ctx._srvExp[c.cc] = true;
		for (const ci of c.cities)
			ctx._srvExp[ci.key] = true;
	}
}

// The radio of a server row.
const radioOf = (row) => (row.children || []).find((c) => c && c.tag === 'input');

// Render the panel's list with every branch open and pick every server row
// with "Use server", the way a user could.
function pressEveryServerRow(ctx) {
	ctx._srvListEl = El('div', {});
	ctx._srvFilter = ctx._srvFilter || '';
	ctx.srvClosePanel = () => {};
	expandAll(ctx);
	ctx.srvRenderList();
	const rows = findAllClass(ctx._srvListEl, 'bw-tree-srv');
	for (const r of rows) {
		radioOf(r).attrs.change();
		ctx.srvSetChosen(ctx._srvDraft);
	}
	return { rows, rendered: text(ctx._srvListEl) };
}

test('a failed load for other countries offers none of the old servers', async () => {
	const servers = (_p, locations) => locations[0] === 'ch'
		? { relays: relaysIn('ch', 3), available: true }
		: Promise.reject(new Error('page unavailable'));
	const { ctx } = srvCtx(servers, { catalogue: [ 'ch' ], _serverChosen: 'US#2400' },
		PIN);
	await initialLoad(ctx);
	assert.equal(ctx._serverData.relays.length, 3, 'the CH list did not load');
	ctx.catalogue = [ 'us' ];
	await ctx.refreshServerList();
	assert.match(ctx._serverError, /page unavailable/);
	const { rows, rendered } = pressEveryServerRow(ctx);
	assert.equal(rows.length, 0, 'server rows from the old selection are still on offer');
	assert.doesNotMatch(rendered, /CH#/);
	assert.equal(ctx._serverChosen, 'US#2400', 'the pin changed');
	assert.equal(ctx.srvRelayByHost('CH#0'), null);
});

test('a failed load for another hop mode offers none of the old servers', async () => {
	let hop = 'standard';
	const servers = (_p, _l, h) => h === 'standard'
		? { relays: relaysIn('ch', 3), available: true }
		: Promise.reject(new Error('page unavailable'));
	const { ctx } = srvCtx(servers, { catalogue: [ 'ch' ], _serverChosen: '' });
	ctx.hopMode = () => hop;
	await initialLoad(ctx);
	assert.equal(ctx._serverData.relays.length, 3);
	hop = 'double';
	await ctx.refreshServerList();
	const { rows } = pressEveryServerRow(ctx);
	assert.equal(rows.length, 0, 'standard servers stay on offer for a double-hop tunnel');
	assert.equal(ctx._serverChosen, '', 'a stale server was pinned');
});

test('a failed load for another account offers none of the old account\'s servers', async () => {
	// Same locations, same mode name, other account (of the same provider,
	// even): a server id from one account's list means nothing in another's,
	// and a plan's servers are not another plan's.
	let aid = 'acme1';
	const servers = (a) => a === 'acme1'
		? { relays: relaysIn('ch', 3), available: true }
		: Promise.reject(new Error('page unavailable'));
	const { ctx, calls } = srvCtx(servers, { catalogue: [ 'ch' ], _serverChosen: '' });
	ctx.accountId = () => aid;
	await initialLoad(ctx);
	assert.equal(ctx._serverData.relays.length, 3);
	aid = 'acme2';
	await ctx.refreshServerList();
	assert.equal(calls().slice(-1)[0].args[0], 'acme2', 'the list was not asked of the new account');
	assert.equal(ctx._serverData, null, 'the other account\'s list is kept on offer');
	assert.deepEqual(ctx.skTree(ctx), [], 'the other account\'s servers are still in the chooser');
});

test('a failed reload of the same selection keeps its servers on offer', async () => {
	// Same locations, same hop mode: the list is still the right one, only
	// not refreshed; taking it away would leave the user nothing to pick.
	let fail = false;
	const servers = () => fail ? Promise.reject(new Error('page unavailable'))
		: { relays: relaysIn('us', 3), available: true };
	const { ctx } = srvCtx(servers, { _serverChosen: '' });
	await initialLoad(ctx);
	fail = true;
	await ctx.refreshServerList();
	const { rows } = pressEveryServerRow(ctx);
	assert.ok(rows.some((r) => radioOf(r).attrs['data-bw-focus'] === 'srv:US#1'));
});

test('a successful load clears an earlier error', async () => {
	const { ctx } = srvCtx(pagedServers({ g1: relays(5) }, 1000), { _serverError: 'old' });
	await ctx.refreshServerList();
	assert.equal(ctx._serverError, null);
});

test('the error is drawn in the server panel with a way to try again', () => {
	const { ctx } = srvCtx(pagedServers({ g1: relays(5) }, 1000), {
		_serverError: 'page unavailable', _serverData: null,
		_srvListEl: El('div', {}), _srvFilter: ''
	});
	let retried = 0;
	ctx.refreshServerList = () => { retried++; };
	ctx.srvRenderList();
	const row = findOneClass(ctx._srvListEl, 'bw-srv-error');
	assert.ok(row, 'no error row');
	assert.match(text(row), /page unavailable/);
	const retry = findOneClass(row, 'bw-srv-retry');
	assert.ok(retry, 'no retry control');
	retry.attrs.click({ stopPropagation() {}, preventDefault() {} });
	assert.equal(retried, 1);
});

test('a newer refresh supersedes a walk that is still paging', async () => {
	let release;
	const gate = new Promise((r) => { release = r; });
	const all = relays(2500, 'OLD');
	let n = 0;
	const slow = (_p, _l, _h, offset) => {
		n++;
		if (offset === undefined)
			return TOO_LARGE;
		const start = offset | 0;
		const page = { relays: all.slice(start, start + 1000), total: all.length,
			offset: start, available: true, generation: 'g1' };
		if (start + 1000 < all.length)
			page.next = start + 1000;
		// The second page of the first walk hangs until released.
		return n === 3 ? gate.then(() => page) : page;
	};
	const { ctx } = srvCtx(slow);
	const first = ctx.refreshServerList();
	await new Promise((r) => setTimeout(r, 0));
	// The catalogue changes (another hop mode, say): a new refresh starts
	// and finishes.
	ctx.catalogue = [];
	ctx.refreshServerList();
	release();
	await first;
	assert.equal(ctx._serverData, null,
		'the superseded walk wrote its list over the newer state');
	assert.equal(ctx._serverError, null, 'the superseded walk reported an error');
	assert.equal(n, 3, 'the superseded walk kept fetching pages');
});

// ── badges and view filters come from what the provider declares ─────────

// A panel over a loaded list, with the panel body built the way opening it
// builds it (the filter row with the feature boxes, then the list).
async function panelOver(list, state, rec) {
	const { ctx } = srvCtx(() => ({ relays: list, available: true }), state, undefined, rec);
	await initialLoad(ctx);
	ctx.srvClosePanel = () => {};
	ctx.srvPanel = El('div', { class: 'bw-pool-panel' });
	expandAll(ctx);
	ctx.srvRenderPanelBody(ctx.srvPanel);
	return ctx;
}

function featureBoxes(panel) {
	return findAllClass(panel, 'bw-feat').map((l) => ({
		label: text(l),
		box: (l.children || []).find((c) => c && c.tag === 'input')
	}));
}

function serverRow(ctx, id) {
	return findAllClass(ctx._srvListEl, 'bw-tree-srv')
		.find((r) => radioOf(r).attrs['data-bw-focus'] === 'srv:' + id) || null;
}

test('the panel offers a filter for each declared feature, labelled by the plugin', async () => {
	const ctx = await panelOver(relaysIn('us', 2));
	assert.deepEqual(featureBoxes(ctx.srvPanel).map((f) => f.label), [ 'P2P only', 'Free only' ],
		'the feature filters are not the declared features with the plugin\'s labels');
	featureBoxes(ctx.srvPanel).forEach((f) => assert.equal(f.box.attrs.type, 'checkbox'));
});

test('a provider that declares no features gets no feature filters', async () => {
	const ctx = await panelOver(relaysIn('us', 2, () => ({ features: [ 'p2p' ] })), {},
		F.record({ caps: F.caps({ features: [] }) }));
	assert.equal(featureBoxes(ctx.srvPanel).length, 0, 'a filter for an undeclared feature');
	assert.equal(findAllClass(ctx._srvListEl, 'bw-feat-badge').length, 0,
		'a badge for an undeclared feature');
});

test('badges render for declared features only; an undeclared tag renders nothing', async () => {
	const ctx = await panelOver(relaysIn('us', 1, () => ({ features: [ 'p2p', 'weird', 'free' ] })));
	const row = serverRow(ctx, 'US#0');
	assert.ok(row, 'no server row');
	assert.deepEqual(findAllClass(row, 'bw-feat-badge').map(text), [ 'P2P', 'free' ],
		'the badges are not the plugin\'s badge texts of the declared features');
	assert.doesNotMatch(text(row), /weird/, 'an undeclared feature tag reached the page');
});

test('a feature filter narrows the tree and a search alike', async () => {
	const ctx = await panelOver(relaysIn('us', 3, (i) => ({ features: i === 0 ? [] : [ 'p2p' ] })));
	const p2p = featureBoxes(ctx.srvPanel).find((f) => f.label === 'P2P only').box;
	p2p.checked = true;
	p2p.attrs.change();
	expandAll(ctx);
	ctx.srvRenderList();
	assert.equal(serverRow(ctx, 'US#0'), null, 'a server without the feature is still listed');
	assert.ok(serverRow(ctx, 'US#1') && serverRow(ctx, 'US#2'), 'the p2p servers stay');
	assert.deepEqual(ctx.skSearch(ctx, 'us').map((r) => r.id), [ 'US#1', 'US#2' ],
		'a search finds a server the filter excludes');
	p2p.checked = false;
	p2p.attrs.change();
	expandAll(ctx);
	ctx.srvRenderList();
	assert.ok(serverRow(ctx, 'US#0'), 'turning the filter off restores the list');
});

test('the IPv6 badge shows only where the provider decides IPv6 per server', async () => {
	const v6list = () => relaysIn('us', 1, () => ({ ipv6: true }));
	const auto = F.uciWith({ ipv6_mode: 'auto' });
	const per = await (async () => {
		const { ctx } = srvCtx(() => ({ relays: v6list(), available: true }), {}, auto);
		await initialLoad(ctx);
		ctx._srvListEl = El('div', {});
		expandAll(ctx);
		ctx.srvRenderList();
		return ctx;
	})();
	assert.equal(findAllClass(per._srvListEl, 'bw-srv-v6').length, 1,
		'a per-server IPv6 provider shows no IPv6 badge under auto');
	const { ctx: all } = srvCtx(() => ({ relays: v6list(), available: true }), {}, auto,
		F.record({ caps: F.caps({ ipv6: 'all' }) }));
	await initialLoad(all);
	all._srvListEl = El('div', {});
	expandAll(all);
	all.srvRenderList();
	assert.equal(findAllClass(all._srvListEl, 'bw-srv-v6').length, 0,
		'a badge that every server would carry is noise');
});
