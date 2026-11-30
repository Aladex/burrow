// SPDX-License-Identifier: MIT
// The generic WireGuard plugin inside the real page: loaded the way LuCI
// loads it, with the capabilities the provider module declares. There is no
// sign-in: the plugin's part is the detail of its row on the Providers tab,
// where files are imported (picked or pasted), listed and removed
// through the provider's rpc methods. Asserted here: what the user sees, what
// is sent and when, that nothing is sent for input the provider would refuse,
// that the file's text (it holds a private key) leaves the page once it is
// imported, and that removal asks first.
//
// Run: node --test providers/wireguard/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text, findAllClass, htmlAssignments, fakeDocument } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { wgPage, backend, settle, CONF, PRIVATE } from './page.mjs';

const EV = { preventDefault() {} };

function options(sel) {
	return sel.children.filter((o) => o && o.tag === 'option').map((o) => [ o.attrs.value, text(o) ]);
}
// The segments of the hop-mode control: the mode each one picks, its label.
function segments(seg) {
	return seg.children.filter((b) => b && b.tag === 'button')
		.map((b) => [ b.attrs['data-bw-focus'].replace(/^hop:/, ''), text(b) ]);
}
function section(ctx) {
	return findAllClass(ctx.provListEl, 'bw-prov').find((s) => s.attrs['data-provider'] === 'wireguard');
}
function writes(be, method) {
	return be.writes.filter((w) => w.method === method);
}
async function fill(plugin, v) {
	plugin.textEl.value = v.text !== undefined ? v.text : CONF;
	plugin.nameEl.value = v.name !== undefined ? v.name : 'home';
	plugin.countryEl.value = v.country !== undefined ? v.country : 'de';
	plugin.cityEl.value = v.city !== undefined ? v.city : 'Berlin';
	await plugin.importBtn.attrs.click(EV);
	await settle();
}

const HOME = { name: 'home', country: 'de', city: 'Berlin', peers: 1, ipv6: 1, preshared: 1 };
const SERVICE = { name: 'service', country: 'nl', city: '', peers: 2, ipv6: 1, preshared: 0 };

test('the plugin loads, and the provider\'s row holds the import in its detail', async () => {
	const { ctx, page } = await wgPage();
	assert.ok(ctx.usable('wireguard'), 'the plugin was refused: ' + ctx.prov('wireguard').pluginProblem);
	assert.equal(ctx.providerLabel('wireguard'), 'WireGuard');
	const sec = section(ctx);
	assert.ok(sec, 'no row for WireGuard');
	assert.doesNotMatch(text(findAllClass(sec, 'bw-prov-row')[0]), /Sign in/, 'nothing to sign in to');
	assert.ok(findAllClass(sec, 'bw-prov-detail')[0].contains(ctx.accountPlugin('wireguard1').importBtn),
		'the import form is in the detail');
	assert.match(text(sec), /Import the WireGuard configuration files/);
	assert.match(text(sec), /share one \[Interface\]/);
	assert.deepEqual(htmlAssignments(page), [], 'nothing on the page may go through innerHTML');
});

test('one hop mode, the file\'s resolvers, and IPv6 decided per server', async () => {
	const { ctx } = await wgPage();
	assert.deepEqual(segments(ctx.hopSeg), [ [ 'standard', 'Standard' ] ]);
	assert.deepEqual(options(ctx.dnsSel).map((o) => o[0]), [ 'off', 'config' ]);
	assert.match(options(ctx.dnsSel)[1][1], /Resolvers from the imported configuration/);
	assert.ok(options(ctx.v6Sel).map((o) => o[0]).includes('auto'), 'per-server IPv6 offers Automatic');
});

test('the list: nothing imported yet, then each file with its place and servers', async () => {
	let p = await wgPage();
	assert.match(text(p.plugin.listEl), /Nothing is imported yet/);
	p = await wgPage({ configs: [ HOME, SERVICE ] });
	const rows = findAllClass(p.plugin.listEl, 'bw-wg-row');
	assert.deepEqual(rows.map((r) => r.attrs['data-name']), [ 'home', 'service' ]);
	assert.match(text(rows[0]), /^homeBerlin, DE; 1 server, IPv6 on 1, preshared key on 1 Remove$/);
	assert.match(text(rows[1]), /^serviceNL; 2 servers, IPv6 on 1 Remove$/);
	assert.match(text(p.plugin.listEl), /Interface addresses: 10\.66\.66\.2\/32/);
});

test('the row says how many files are imported, and follows an import and a removal', async () => {
	const state = (ctx) => text(findAllClass(section(ctx), 'bw-prov-state')[0]);
	let p = await wgPage();
	assert.equal(state(p.ctx), 'nothing imported yet');
	p = await wgPage({ configs: [ HOME, SERVICE ] });
	assert.equal(state(p.ctx), '2 files imported');
	p = await wgPage({ configs: [ HOME ] });
	assert.equal(state(p.ctx), '1 file imported');
	p = await wgPage({ backend: backend([], { list: { ok: false, error: 'the store is unreadable' } }) });
	assert.equal(state(p.ctx), 'the imported files could not be listed');
	// After an import the list is read again, and the row redrawn with it.
	p = await wgPage();
	await fill(p.plugin, {});
	await settle();
	assert.equal(state(p.ctx), '1 file imported');
});

test('Import on the row opens the detail and puts the keyboard on the file field', async () => {
	// The page opens on the Providers tab, as the address asks.
	const saved = globalThis.window;
	globalThis.window = Object.assign({}, saved, { location: { hash: '#providers' } });
	try {
		const { ctx, plugin } = await wgPage();
		const row = section(ctx);
		const btn = findAllClass(findAllClass(row, 'bw-prov-act')[0], 'cbi-button')[0];
		assert.equal(text(btn), 'Import');
		assert.ok(findAllClass(row, 'bw-prov-detail')[0].classList.contains('hidden'), 'precondition: closed');
		btn.attrs.click({ preventDefault() {} });
		assert.ok(!findAllClass(row, 'bw-prov-detail')[0].classList.contains('hidden'));
		assert.equal(fakeDocument.activeElement, plugin.fileEl);
	} finally {
		globalThis.window = saved;
	}
});

test('a list the provider cannot answer says so', async () => {
	const { plugin } = await wgPage({ backend: backend([], { list: { ok: false, error: 'the store is unreadable' } }) });
	assert.match(text(plugin.listEl), /could not be listed: the store is unreadable/);
});

test('importing sends the form once, empties the text that held the key, and says to refresh', async () => {
	const { ctx, plugin, be, L } = await wgPage();
	await fill(plugin, {});
	assert.deepEqual(writes(be, 'import').map((w) => w.args),
		[ { name: 'home', country: 'de', city: 'Berlin', text: CONF } ]);
	assert.equal(plugin.textEl.value, '', 'the private key stays in the page');
	assert.equal(plugin.nameEl.value, '');
	const n = ctx._notices.find((x) => /Imported home with 1 server\./.test(x.text));
	assert.ok(n, 'no notice');
	assert.match(n.text, /Refresh the server list to connect to it/);
	assert.match(text(plugin.listEl), /home/);
	assert.equal(L.rpcCalls.filter((c) => c.method === 'provider_rpc' && c.args[1] === 'list').length, 2,
		'the list is read again after the import');
	assert.ok(!JSON.stringify(ctx._notices).includes(PRIVATE) && !text(section(ctx)).includes(PRIVATE),
		'the key reached a notice or the page');
});

test('what the file did not use is named in the notice', async () => {
	const be = backend([], { import: { ok: true, name: 'home', peers: 2, replaced: false, ignored: [ 'MTU', 'PostUp' ] } });
	const { ctx, plugin } = await wgPage({ backend: be });
	await fill(plugin, {});
	const n = ctx._notices.find((x) => /Imported home with 2 servers\./.test(x.text));
	assert.ok(n);
	assert.match(n.text, /Not used: MTU, PostUp\./);
});

test('input the provider would refuse is not sent', async () => {
	const cases = [
		[ { text: '   ' }, /Pick a file or paste its text first/ ],
		[ { name: 'Home' }, /Give the file a name/ ],
		[ { name: '' }, /Give the file a name/ ],
		[ { country: 'deu' }, /two-letter code/ ],
		[ { country: '' }, /two-letter code/ ],
		[ { text: CONF + '#' + 'x'.repeat(65536) }, /larger than 64 KiB/ ]
	];
	for (const [ v, msg ] of cases) {
		const { plugin, be } = await wgPage();
		await fill(plugin, v);
		assert.equal(writes(be, 'import').length, 0, 'sent: ' + JSON.stringify(Object.keys(v)));
		assert.match(text(plugin.msgEl), msg);
		assert.ok(plugin.msgEl.classList.contains('bw-wg-bad'));
	}
});

test('a country is sent in lower case', async () => {
	const { plugin, be } = await wgPage();
	await fill(plugin, { country: 'NL ' });
	assert.equal(writes(be, 'import')[0].args.country, 'nl');
});

test('a refusal is shown in the provider\'s words, and the text stays to be fixed', async () => {
	const be = backend([], { import: { ok: false, code: 'invalid_input',
		error: 'line 9: Endpoint vpn.example.com is a host name; burrow needs the server\'s IP address' } });
	const { plugin } = await wgPage({ backend: be });
	await fill(plugin, {});
	assert.match(text(plugin.msgEl), /Endpoint vpn\.example\.com is a host name/);
	assert.equal(plugin.textEl.value, CONF);
	assert.equal(plugin.importBtn.disabled, false, 'the button stays disabled after a refusal');
});

test('a failed call is reported, and the button comes back', async () => {
	const be = backend([], { import: () => { throw new Error('rpc timed out'); } });
	const { plugin } = await wgPage({ backend: be });
	await fill(plugin, {});
	assert.match(text(plugin.msgEl), /The import failed: rpc timed out/);
	assert.equal(plugin.importBtn.disabled, false);
});

test('a second press while an import runs sends nothing more', async () => {
	const pending = [];
	const be = backend([], { import: () => new Promise((r) => { pending.push(r); }) });
	const { plugin } = await wgPage({ backend: be });
	plugin.textEl.value = CONF;
	plugin.nameEl.value = 'home';
	plugin.countryEl.value = 'de';
	const first = plugin.importBtn.attrs.click(EV);
	assert.equal(plugin.importBtn.disabled, true);
	// Not awaited: a second import, if one were sent, would wait for an
	// answer of its own.
	const second = plugin.importBtn.attrs.click(EV);
	await settle();
	const sent = be.writes.length;
	pending.forEach((r) => r({ ok: true, name: 'home', peers: 1, ignored: [] }));
	await Promise.all([ first, second ]);
	await settle();
	assert.equal(sent, 1);
	assert.equal(plugin.importBtn.disabled, false);
});

test('a picked file fills the text, and its name the name field', async () => {
	const { plugin } = await wgPage();
	await plugin.fileEl.attrs.change({ target: { files: [ { name: 'Home Server (1).conf', size: CONF.length,
		text: () => Promise.resolve(CONF) } ] } });
	assert.equal(plugin.textEl.value, CONF);
	assert.equal(plugin.nameEl.value, 'home-server-1');
	plugin.nameEl.value = 'mine';
	await plugin.fileEl.attrs.change({ target: { files: [ { name: 'other.conf', size: 10, text: () => Promise.resolve('x') } ] } });
	assert.equal(plugin.nameEl.value, 'mine', 'a name the user typed is kept');
});

// A file read that can be finished by the test, in any order.
function slowFile(name, text) {
	let done;
	const p = new Promise((r) => { done = r; });
	return { file: { name, size: text.length, text: () => p }, finish: () => done(text) };
}
const FIRST = CONF.replace('10.66.66.2/32', '10.66.66.3/32');

test('an older read that finishes last does not replace the newer selection', async () => {
	const { plugin } = await wgPage();
	const first = slowFile('first.conf', FIRST);
	const second = slowFile('second.conf', CONF);
	const p1 = plugin.fileEl.attrs.change({ target: { files: [ first.file ] } });
	const p2 = plugin.fileEl.attrs.change({ target: { files: [ second.file ] } });
	second.finish();
	await p2;
	assert.equal(plugin.textEl.value, CONF);
	assert.equal(plugin.nameEl.value, 'second');
	first.finish();
	await p1;
	assert.equal(plugin.textEl.value, CONF, 'the older file replaced the newer one');
	assert.equal(plugin.nameEl.value, 'second');
});

test('a read that finishes after an import does not put key text back into the emptied form', async () => {
	const { plugin, be } = await wgPage();
	const first = slowFile('first.conf', FIRST);
	const second = slowFile('second.conf', CONF);
	const p1 = plugin.fileEl.attrs.change({ target: { files: [ first.file ] } });
	const p2 = plugin.fileEl.attrs.change({ target: { files: [ second.file ] } });
	second.finish();
	await p2;
	plugin.countryEl.value = 'de';
	await plugin.importBtn.attrs.click(EV);
	await settle();
	assert.deepEqual(writes(be, 'import').map((w) => w.args.text), [ CONF ]);
	assert.equal(plugin.textEl.value, '');
	first.finish();
	await p1;
	assert.equal(plugin.textEl.value, '', 'a finished read put a file back into the emptied form');
	assert.equal(plugin.nameEl.value, '');
});

test('a read still running when an import starts is dropped too', async () => {
	const { plugin, be } = await wgPage();
	const late = slowFile('late.conf', FIRST);
	plugin.textEl.value = CONF;
	plugin.nameEl.value = 'home';
	plugin.countryEl.value = 'de';
	const p = plugin.fileEl.attrs.change({ target: { files: [ late.file ] } });
	await plugin.importBtn.attrs.click(EV);
	await settle();
	late.finish();
	await p;
	assert.deepEqual(writes(be, 'import').map((w) => w.args.text), [ CONF ]);
	assert.equal(plugin.textEl.value, '');
});

test('while an import runs the file and the text are locked, and a pick then is not read', async () => {
	// The ordering that put key text back: an import is under way, a file is
	// picked, the import succeeds and empties the form, the read finishes.
	let finishImport;
	const be = backend([], { import: () => new Promise((r) => { finishImport = r; }) });
	const { plugin } = await wgPage({ backend: be });
	plugin.textEl.value = CONF;
	plugin.nameEl.value = 'home';
	plugin.countryEl.value = 'de';
	const importing = plugin.importBtn.attrs.click(EV);
	assert.deepEqual([ plugin.importBtn.disabled, plugin.fileEl.disabled, plugin.textEl.disabled ], [ true, true, true ]);
	const late = slowFile('late.conf', FIRST);
	let read = false;
	const picked = plugin.fileEl.attrs.change({ target: { files: [ Object.assign({}, late.file,
		{ text: () => { read = true; return late.file.text(); } }) ] } });
	await settle();
	finishImport({ ok: true, name: 'home', peers: 1, ignored: [] });
	await importing;
	await settle();
	late.finish();
	await picked;
	assert.equal(read, false, 'a file picked during the import was read');
	assert.equal(plugin.textEl.value, '', 'key text came back into the emptied form');
	assert.deepEqual([ plugin.importBtn.disabled, plugin.fileEl.disabled, plugin.textEl.disabled ], [ false, false, false ]);
});

// ── an identity still recorded for instances: the explicit override ───────
const IN_USE = 'this file has another [Interface] (PrivateKey, Address or DNS) than the identity instances still ' +
	'hold, and a WireGuard account holds one identity. Import it into another WireGuard account, or reset or ' +
	'delete them first, or replace the identity: they then get the new one at their next key renewal ' +
	'(in use by: main, gone)';
function refusingOnce(message) {
	let n = 0;
	return backend([], { import: (args) => (n++ === 0 || !args.replace_identity)
		? { ok: false, code: 'invalid_input', error: message }
		: { ok: true, name: args.name, peers: 1, ignored: [] } });
}
const replaceBtn = (plugin) => findAllClass(plugin.msgEl, 'bw-wg-replace')[0];

test('a missing instance named like an object property is still said to exist no longer', async () => {
	const { plugin } = await wgPage({ backend: refusingOnce(IN_USE.replace('main, gone', 'main, constructor')) });
	await fill(plugin, {});
	assert.match(text(plugin.msgEl), /Still recorded as using the current identity: main, constructor \(no longer exists\)\./);
});

test('an import refused only for instances holding the identity offers to replace it', async () => {
	const be = refusingOnce(IN_USE);
	const { plugin } = await wgPage({ backend: be });
	await fill(plugin, {});
	assert.match(text(plugin.msgEl), /in use by: main, gone/);
	assert.match(text(plugin.msgEl), /Still recorded as using the current identity: main, gone \(no longer exists\)\./,
		'an instance the page does not know is said to exist no longer');
	assert.ok(replaceBtn(plugin), 'no Replace the identity button');
	assert.equal(text(replaceBtn(plugin)), 'Replace the identity');
	assert.equal(plugin.textEl.value, CONF, 'the file stays for the retry');
});

test('replacing asks first, then sends the same form with the override', async () => {
	const be = refusingOnce(IN_USE);
	const { ctx, plugin } = await wgPage({ backend: be });
	await fill(plugin, {});
	const asked = [];
	globalThis.window.confirm = (q) => { asked.push(q); return false; };
	await replaceBtn(plugin).attrs.click(EV);
	assert.equal(writes(be, 'import').length, 1, 'replaced without consent');
	assert.match(asked[0], /get the new one at their next renewal \(within a day\), or immediately after Reset settings or Delete/);
	assert.match(asked[0], /\(main, gone\)/);
	globalThis.window.confirm = () => true;
	await replaceBtn(plugin).attrs.click(EV);
	await settle();
	const sent = writes(be, 'import').map((w) => w.args);
	assert.equal(sent.length, 2);
	assert.deepEqual(sent[1], Object.assign({}, sent[0], { replace_identity: true }));
	assert.equal(sent[0].replace_identity, undefined, 'the first import carried the override');
	assert.equal(plugin.textEl.value, '');
	assert.ok(ctx._notices.some((n) => /Imported home with 1 server\./.test(n.text)));
});

test('no override is offered where it cannot help', async () => {
	for (const msg of [ 'this file has another [Interface] (PrivateKey, Address or DNS) than the configurations ' +
		'already imported, and a WireGuard account holds one identity. Import it into another WireGuard account, or ' +
		'remove the existing imported configurations first; instances using them must be reset or deleted',
		'line 3: an Address value is not an address' ]) {
		const { plugin } = await wgPage({ backend: refusingOnce(msg) });
		await fill(plugin, {});
		assert.equal(replaceBtn(plugin), undefined, 'offered for: ' + msg);
	}
	// A refused override is shown as it is, not offered again.
	const be = backend([], { import: () => ({ ok: false, code: 'invalid_input', error: IN_USE }) });
	const { plugin } = await wgPage({ backend: be });
	await fill(plugin, {});
	globalThis.window.confirm = () => true;
	await replaceBtn(plugin).attrs.click(EV);
	await settle();
	assert.equal(replaceBtn(plugin), undefined, 'the override was offered again after it was refused');
	assert.match(text(plugin.msgEl), /in use by: main, gone/);
});

test('a picked file that is too large is not read', async () => {
	const { plugin } = await wgPage();
	let read = false;
	await plugin.fileEl.attrs.change({ target: { files: [ { name: 'big.conf', size: 70000,
		text: () => { read = true; return Promise.resolve(''); } } ] } });
	assert.equal(read, false);
	assert.match(text(plugin.msgEl), /larger than 64 KiB/);
});

test('removing asks first, then removes and says to refresh', async () => {
	const { ctx, plugin, be } = await wgPage({ configs: [ HOME, SERVICE ] });
	const button = (name) => findAllClass(plugin.listEl, 'bw-wg-row').find((r) => r.attrs['data-name'] === name)
		.children.find((c) => c.attrs && c.attrs.class === 'cbi-value-field').children
		.find((c) => c && c.tag === 'button');
	const asked = [];
	globalThis.window.confirm = (q) => { asked.push(q); return false; };
	await button('service').attrs.click(EV);
	assert.equal(writes(be, 'remove').length, 0, 'removed without consent');
	assert.match(asked[0], /Remove the imported file service\?/);
	globalThis.window.confirm = () => true;
	await button('service').attrs.click(EV);
	await settle();
	assert.deepEqual(writes(be, 'remove').map((w) => w.args), [ { name: 'service' } ]);
	assert.ok(ctx._notices.some((n) => /Removed service\. Refresh the server list/.test(n.text)));
	assert.deepEqual(findAllClass(plugin.listEl, 'bw-wg-row').map((r) => r.attrs['data-name']), [ 'home' ]);
});

test('a removal the provider refuses is reported', async () => {
	const be = backend([ HOME ], { remove: { ok: false, error: 'the secret store could not be written', code: 'provider' } });
	const { ctx, plugin } = await wgPage({ backend: be });
	globalThis.window.confirm = () => true;
	const row = findAllClass(plugin.listEl, 'bw-wg-row')[0];
	const btn = row.children.find((c) => c.attrs && c.attrs.class === 'cbi-value-field').children
		.find((c) => c && c.tag === 'button');
	await btn.attrs.click(EV);
	await settle();
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && /home could not be removed: the secret store/.test(n.text)));
});
