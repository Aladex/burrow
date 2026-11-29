// SPDX-License-Identifier: MIT
// Take the screenshots of the scenes render.mjs wrote (out/scenes.json) with
// a headless Chrome, driven over the DevTools protocol with node's own
// WebSocket: no browser automation package to install.
//
// The viewport is emulated the way a device reports itself: width, height,
// pixel ratio and the screen size. That matters for the bootstrap theme,
// whose mobile stylesheet is linked with `max-device-width: 854px` — a narrow
// desktop window never applies it, an emulated phone does.
//
// Usage: node shoot.mjs [chrome binary]    (default: $CHROME or google-chrome-stable)
// Writes ../../../docs/screenshots/<scene>.png, then, when ImageMagick is
// installed, reduces each to a 256-colour palette without dithering: flat
// interface colours survive it unchanged, and the files shrink to about a
// third.

import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'out');
const SHOTS = join(HERE, '../../../docs/screenshots');
const CHROME = process.argv[2] || process.env.CHROME || 'google-chrome-stable';

function launch() {
	const profile = mkdtempSync(join(tmpdir(), 'burrow-shots-'));
	const proc = spawn(CHROME, [ '--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + profile,
		'--no-first-run', '--no-default-browser-check', '--hide-scrollbars', '--allow-file-access-from-files',
		'--force-color-profile=srgb', '--font-render-hinting=none', 'about:blank' ], { stdio: [ 'ignore', 'ignore', 'pipe' ] });
	return new Promise((resolve, reject) => {
		let err = '';
		proc.stderr.on('data', (d) => {
			err += d;
			const m = /DevTools listening on (ws:\/\/\S+)/.exec(err);
			if (m)
				resolve({ proc, ws: m[1], profile });
		});
		proc.on('exit', (code) => reject(new Error('chrome exited with ' + code + ': ' + err)));
	});
}

// A minimal client: send(method, params, sessionId) -> result; once(event).
function connect(url) {
	const ws = new WebSocket(url);
	let id = 0;
	const pending = new Map();
	const waiters = [];
	ws.onmessage = (ev) => {
		const msg = JSON.parse(ev.data);
		if (msg.id != null && pending.has(msg.id)) {
			const p = pending.get(msg.id);
			pending.delete(msg.id);
			msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
			return;
		}
		for (let i = 0; i < waiters.length; i++)
			if (waiters[i].method === msg.method && waiters[i].session === msg.sessionId) {
				waiters.splice(i, 1)[0].resolve(msg.params);
				break;
			}
	};
	return new Promise((resolve) => {
		ws.onopen = () => resolve({
			send(method, params, sessionId) {
				const m = { id: ++id, method, params: params || {} };
				if (sessionId)
					m.sessionId = sessionId;
				ws.send(JSON.stringify(m));
				return new Promise((res, rej) => pending.set(m.id, { resolve: res, reject: rej }));
			},
			once(method, session) {
				return new Promise((res) => waiters.push({ method, session, resolve: res }));
			},
			close() { ws.close(); }
		});
	});
}

async function shoot(cdp, scene) {
	const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
	const { sessionId: s } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
	const vp = scene.viewport;
	await cdp.send('Page.enable', {}, s);
	await cdp.send('Emulation.setDeviceMetricsOverride', {
		width: vp.width, height: vp.height, deviceScaleFactor: vp.mobile ? 2 : 1, mobile: vp.mobile,
		screenWidth: vp.width, screenHeight: vp.height
	}, s);
	await cdp.send('Emulation.setEmulatedMedia', { features: [ { name: 'prefers-color-scheme', value: 'light' } ] }, s);
	const loaded = cdp.once('Page.loadEventFired', s);
	await cdp.send('Page.navigate', { url: pathToFileURL(join(OUT, scene.file)).href }, s);
	await loaded;
	// Fonts and layout settle.
	await cdp.send('Runtime.evaluate', { expression: 'document.fonts.ready.then(() => true)', awaitPromise: true }, s);
	const geom = await cdp.send('Runtime.evaluate', { returnByValue: true, expression: `(() => {
		const doc = document.documentElement;
		const sel = ${JSON.stringify(scene.clip)};
		const pad = 8;
		if (!sel) {
			const h = ${scene.modal ? 'Math.max(innerHeight, document.querySelector(".modal").getBoundingClientRect().bottom + 40)' : 'doc.scrollHeight'};
			return { x: 0, y: 0, width: innerWidth, height: h, overflow: doc.scrollWidth > innerWidth ? doc.scrollWidth : 0 };
		}
		const el = document.querySelector(sel);
		if (!el)
			return { missing: sel };
		const r = el.getBoundingClientRect();
		return { x: Math.max(0, r.left - pad), y: Math.max(0, r.top + scrollY - pad),
			width: Math.min(innerWidth, r.width + 2 * pad), height: r.height + 2 * pad,
			overflow: doc.scrollWidth > innerWidth ? doc.scrollWidth : 0 };
	})()` }, s);
	const g = geom.result.value;
	if (g.missing)
		throw new Error(scene.name + ': nothing matches ' + g.missing);
	if (scene.modal)
		await cdp.send('Runtime.evaluate', { expression: 'document.querySelector("#modal_overlay").style.bottom = "auto"; ' +
			'document.querySelector("#modal_overlay").style.minHeight = "100%"' }, s);
	const shot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true,
		clip: { x: g.x, y: g.y, width: g.width, height: g.height, scale: 1 } }, s);
	writeFileSync(join(SHOTS, scene.name + '.png'), Buffer.from(shot.data, 'base64'));
	await cdp.send('Target.closeTarget', { targetId });
	return g;
}

const scenes = JSON.parse(readFileSync(join(OUT, 'scenes.json'), 'utf8'));
mkdirSync(SHOTS, { recursive: true });
const chrome = await launch();
const cdp = await connect(chrome.ws);
try {
	for (const sc of scenes) {
		const g = await shoot(cdp, sc);
		process.stdout.write(`${sc.name}.png ${sc.viewport.width}px${sc.viewport.mobile ? ' (phone)' : ''}` +
			`${g.overflow ? `, page wider than the viewport: ${g.overflow}px` : ''}\n`);
	}
} finally {
	cdp.close();
	// The profile is removed once Chrome has exited: it writes there until
	// the end, and a removal racing it fails with "directory not empty".
	const gone = new Promise((r) => chrome.proc.once('exit', r));
	chrome.proc.kill();
	await gone;
	rmSync(chrome.profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

const pngs = scenes.map((sc) => join(SHOTS, sc.name + '.png'));
const opt = spawnSync('magick', [ 'mogrify', '-strip', '+dither', '-colors', '256',
	'-define', 'png:compression-level=9', '-define', 'png:compression-filter=5', ...pngs ], { stdio: 'inherit' });
process.stdout.write(opt.status === 0 ? 'optimized with ImageMagick\n'
	: 'ImageMagick (magick) not found or failed: the screenshots are left unoptimized\n');
