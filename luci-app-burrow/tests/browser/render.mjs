// SPDX-License-Identifier: MIT
// Render the real page into files a browser can lay out, one per scene.
//
// Nothing here is a mock of the markup: every node comes out of overview.js
// and the providers' own plugins (proton.js, nord.js), driven through the
// node harness the unit suite uses (load() against canned rpcd answers, then
// render() and the page's own methods to open a picker or a dialog), and
// serialised with the state the controls hold. The page sits inside the
// frame the bootstrap theme's header.ut builds, with the theme's own
// stylesheets (fetch-theme.sh), so the screenshots show what a router shows.
//
// The data is made up and plausible: no real account, token or address of
// anybody's. Every date shown is derived from the current time.
//
// Writes out/<scene>.html and out/scenes.json (what shoot.mjs captures).
// Usage: node render.mjs

import { mkdirSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, El } from '../luci-harness.mjs';
import * as F from '../fixtures.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '../../..');
const OUT = join(HERE, 'out');
const PLUGINS = {
	'burrow.provider.proton': join(ROOT, 'providers/proton/htdocs/luci-static/resources/burrow/provider/proton.js'),
	'burrow.provider.nord': join(ROOT, 'providers/nord/htdocs/luci-static/resources/burrow/provider/nord.js')
};

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const NOW = Math.floor(Date.now() / 1000);
const DAY = 86400;

// ── serialising the harness's node records ───────────────────────────────

const VOID = new Set([ 'input', 'br', 'hr', 'img', 'meta', 'link' ]);
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
	.replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// A control's state lives in properties (checked, value, selected, open) the
// view sets after building it; they become the attributes a browser starts
// from. A box the view marks indeterminate gets a data attribute that the
// page's one line of script turns back into the property.
function ser(n, selectValue) {
	if (n == null || n === false)
		return '';
	if (Array.isArray(n))
		return n.map((c) => ser(c, selectValue)).join('');
	if (typeof n === 'string' || typeof n === 'number')
		return esc(n);
	if (typeof n.__html === 'string')
		return n.__html;
	if (!n.tag)
		return '';
	const attrs = Object.assign({}, n.attrs || {});
	if (n.tag === 'input') {
		if (n.value != null && attrs.type !== 'checkbox' && attrs.type !== 'radio')
			attrs.value = n.value;
		if (n.checked)
			attrs.checked = 'checked';
		if (n.indeterminate)
			attrs['data-indeterminate'] = '1';
		if (n.disabled)
			attrs.disabled = 'disabled';
	}
	if (n.tag === 'option') {
		const v = String(attrs.value != null ? attrs.value : '');
		if (n.selected === true || (selectValue != null && v === String(selectValue)))
			attrs.selected = 'selected';
		else
			delete attrs.selected;
		if (n.disabled)
			attrs.disabled = 'disabled';
	}
	if (n.tag === 'details' && n.open)
		attrs.open = 'open';
	if (n.tag === 'button' && n.disabled)
		attrs.disabled = 'disabled';
	const at = Object.entries(attrs)
		// Handlers are not markup, and false or null attributes are absent.
		.filter(([ , v ]) => typeof v !== 'function' && v != null && v !== false)
		.map(([ k, v ]) => ` ${k}="${esc(v)}"`).join('');
	// A style or script element holds raw text: escaping it as markup would
	// turn the quotes of an attribute selector into &quot; and drop the rule.
	const raw = (n.tag === 'style' || n.tag === 'script');
	const inner = raw ? [].concat(n.children || []).join('')
		: ser(n.children, n.tag === 'select' ? n.value : selectValue);
	return VOID.has(n.tag) ? `<${n.tag}${at}>` : `<${n.tag}${at}>${inner}</${n.tag}>`;
}

// ── the made-up router ───────────────────────────────────────────────────

const PROTON_CAPS = {
	login: 'browser_srp',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true }, { id: 'secure_core', entry: 'fixed', ipv6: false },
		{ id: 'tor', entry: 'none', ipv6: false } ],
	ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ '10.2.0.1' ], v6: [ 'fd54:20a4:d33b:b10c:0:2:0:1' ] } ],
	device_limit: null, key_source: 'provider', servers_need_login: true,
	features: [ 'p2p', 'streaming', 'free' ],
	options: [ { name: 'app_version', scope: 'account', type: 'string', default: '',
		pattern: '/^linux-vpn-[a-z0-9-]+@[0-9]+\\\\.[0-9]+\\\\.[0-9]+$/' } ]
};
const NORD_CAPS = {
	login: 'token',
	hop_modes: [ { id: 'single', entry: 'none', ipv6: false }, { id: 'multihop', entry: 'fixed', ipv6: false },
		{ id: 'onion', entry: 'none', ipv6: false } ],
	ipv6: 'none',
	dns: [ { id: 'standard', v4: [ '103.86.96.100', '103.86.99.100' ] }, { id: 'threat', v4: [ '103.86.96.96', '103.86.99.99' ] } ],
	device_limit: null, key_source: 'provider', servers_need_login: false, features: [], options: []
};

function modes(std, sc, tor, ld) {
	return { standard: { count: std, load: ld }, secure_core: { count: sc, load: sc ? ld + 9 : null },
		tor: { count: tor, load: tor ? ld + 14 : null } };
}
function city(code, name, std, v6, ld) {
	return { code, name, gateway_count: std, ipv6_count: v6, modes: modes(std, 0, 0, ld) };
}
// Country rows the way burrow.cache locations_tree() builds them.
const PROTON_TREE = {
	available: true, state: 'ready', provider: 'proton', stats: { gateways: 1214 },
	cached_at: new Date((NOW - 2 * 3600) * 1000).toISOString(),
	countries: [
		{ code: 'ch', name: 'CH', gateway_count: 96, ipv6_count: 61, modes: modes(84, 12, 0, 31),
			cities: [ city('ch-zurich', 'Zurich', 70, 48, 30), city('ch-geneva', 'Geneva', 14, 13, 34) ] },
		{ code: 'de', name: 'DE', gateway_count: 188, ipv6_count: 120, modes: modes(176, 12, 0, 44),
			cities: [ city('de-berlin', 'Berlin', 61, 40, 39), city('de-frankfurt', 'Frankfurt', 102, 70, 47),
				city('de-dusseldorf', 'Düsseldorf', 13, 10, 41) ] },
		{ code: 'gb', name: 'GB', gateway_count: 154, ipv6_count: 101, modes: modes(146, 8, 0, 52),
			cities: [ city('gb-london', 'London', 120, 85, 55), city('gb-manchester', 'Manchester', 26, 16, 38) ] },
		{ code: 'is', name: 'IS', gateway_count: 17, ipv6_count: 0, modes: modes(13, 4, 0, 18),
			cities: [ city('is-reykjavik', 'Reykjavik', 13, 0, 18) ] },
		{ code: 'jp', name: 'JP', gateway_count: 71, ipv6_count: 33, modes: modes(69, 2, 0, 36),
			cities: [ city('jp-tokyo', 'Tokyo', 55, 30, 35), city('jp-osaka', 'Osaka', 14, 3, 40) ] },
		{ code: 'nl', name: 'NL', gateway_count: 244, ipv6_count: 170, modes: modes(231, 9, 4, 38),
			cities: [ city('nl-amsterdam', 'Amsterdam', 231, 170, 38) ] },
		{ code: 'se', name: 'SE', gateway_count: 90, ipv6_count: 52, modes: modes(84, 6, 0, 27),
			cities: [ city('se-stockholm', 'Stockholm', 64, 40, 26), city('se-gothenburg', 'Gothenburg', 20, 12, 30) ] },
		{ code: 'us', name: 'US', gateway_count: 354, ipv6_count: 214, modes: modes(342, 12, 0, 61),
			cities: [ city('us-new-york', 'New York', 92, 60, 66), city('us-chicago', 'Chicago', 51, 30, 58),
				city('us-los-angeles', 'Los Angeles', 88, 52, 63), city('us-miami', 'Miami', 40, 22, 57),
				city('us-seattle', 'Seattle', 35, 20, 49), city('us-dallas', 'Dallas', 36, 30, 60) ] }
	]
};
const NORD_TREE = {
	available: true, state: 'ready', provider: 'nord', stats: { gateways: 5523 },
	cached_at: new Date((NOW - 5 * 3600) * 1000).toISOString(),
	countries: [
		{ code: 'se', name: 'SE', gateway_count: 120, ipv6_count: 0,
			modes: { single: { count: 112, load: 21 }, multihop: { count: 8, load: 14 }, onion: { count: 0, load: null } },
			cities: [ { code: 'se-stockholm', name: 'Stockholm', ipv6_count: 0, gateway_count: 120,
				modes: { single: { count: 112, load: 21 }, multihop: { count: 8, load: 14 } } } ] }
	]
};

function relay(id, cityName, cc, load, extra) {
	return Object.assign({ id, name: id, country: cc, city: cityName, city_code: cc + '-' + cityName.toLowerCase(),
		load, hop_modes: [ 'standard' ], ipv6: true, features: [] }, extra || {});
}
const NL_RELAYS = [
	relay('NL#85', 'Amsterdam', 'nl', 31, { features: [ 'p2p' ] }),
	relay('NL#112', 'Amsterdam', 'nl', 24, { features: [ 'p2p', 'streaming' ] }),
	relay('NL#140', 'Amsterdam', 'nl', 47, { ipv6: false }),
	relay('NL#201', 'Amsterdam', 'nl', 12, { features: [ 'p2p' ] }),
	relay('NL-FREE#33', 'Amsterdam', 'nl', 88, { features: [ 'free' ], ipv6: false }),
	relay('CH#12', 'Zurich', 'ch', 29, { features: [ 'p2p', 'streaming' ] }),
	relay('CH#47', 'Zurich', 'ch', 63),
	relay('CH#58', 'Geneva', 'ch', 18, { features: [ 'p2p' ] }),
	relay('DE#301', 'Berlin', 'de', 41, { features: [ 'streaming' ] }),
	relay('DE#322', 'Berlin', 'de', 55, { ipv6: false })
];

const STATUS_MAIN = {
	instance: 'main', provider: 'proton', account: 'proton1', account_label: 'Work', configured: true, enabled: true, state: 'connected', interface: 'burrow',
	hop_mode: 'standard', gateway: 'NL#112', location: { country: 'nl', city: 'nl-amsterdam' },
	endpoint: '185.107.56.180:51820', latest_handshake_seconds: 38,
	ipv6: { mode: 'auto', active: true, require_ipv6: false },
	registration: { present: true, provider: 'proton', days_left: 311, expired: false },
	rotation: { enabled: true, mode: 'interval', interval: 360, next_run: NOW + 3 * 3600 + 1200 },
	routing: { mode: 'steered', networks: [ 'lan', 'guest', 'iot' ], killswitch: true, ipv6_gateway: true,
		ipv6_wan: true, wan_mtu: 1500, recommended_mtu: 1420, auto_mtu: 1420 }
};
const STATUS_MEDIA = {
	instance: 'media', provider: 'nord', account: 'nord1', account_label: 'NordVPN', configured: true, enabled: true, state: 'connected', interface: 'pv_media',
	hop_mode: 'single', gateway: 'se412.nordvpn.com', location: { country: 'se', city: 'se-stockholm' },
	endpoint: '185.236.42.71:51820', latest_handshake_seconds: 12,
	rotation: { enabled: false }, routing: { mode: 'steered', networks: [ 'lan', 'guest', 'iot' ] }
};
const STATUS_TRAVEL = {
	instance: 'travel', provider: 'proton', account: 'proton2', account_label: 'Family', configured: true, enabled: false, state: 'disconnected',
	interface: 'pv_travel', hop_mode: 'secure_core', rotation: { enabled: false }
};

const UCI = { burrow: {
	globals: { '.type': 'globals', cache_dir: '' },
	// Two Proton accounts (Work on Plus, Family on Free) and a NordVPN one.
	proton1: { '.type': 'account', provider: 'proton', label: 'Work' },
	proton2: { '.type': 'account', provider: 'proton', label: 'Family' },
	nord1: { '.type': 'account', provider: 'nord', label: 'NordVPN' },
	main: { '.type': 'instance', account: 'proton1', interface: 'burrow', enabled: '1', hop_mode: 'standard',
		locations: [ 'nl', 'ch', 'de-berlin' ], auto_routing: '0', source_network: [ 'lan', 'guest' ],
		routing_table: 'burrow', killswitch: '1', ipv6_mode: 'auto', require_ipv6: '0', vpn_dns: 'standard',
		rotation_enabled: '1', rotation_mode: 'interval', rotation_interval: '360', rotation_time: '04:30',
		watchdog: '1', verify_timeout: '8', max_retries: '10', mtu: '1420' },
	media: { '.type': 'instance', account: 'nord1', interface: 'pv_media', enabled: '1', hop_mode: 'single',
		locations: [ 'se' ], auto_routing: '0', source_network: [ 'iot' ], routing_table: 'pv_media',
		vpn_dns: 'threat' },
	travel: { '.type': 'instance', account: 'proton2', interface: 'pv_travel', enabled: '0', hop_mode: 'standard',
		locations: [ 'ch', 'de' ], fixed_server: 'CH#58', killswitch: '1' }
} };

async function page(over) {
	const L = loadView({
		uci: JSON.parse(JSON.stringify(UCI)),
		plugins: PLUGINS,
		rpc: {
			providers: { providers: [
				{ id: 'proton', name: 'Proton VPN', contract_version: 2, capabilities: PROTON_CAPS, rpc: [] },
				{ id: 'nord', name: 'NordVPN', contract_version: 2, capabilities: NORD_CAPS, rpc: [] } ] },
			instances: { instances: [ STATUS_MAIN, STATUS_MEDIA, STATUS_TRAVEL ] },
			session_state: (aid) => (aid === 'proton1'
				? { logged_in: true, expires_at: NOW + 26 * DAY, account: 'work@example.org' }
				: aid === 'proton2'
					? { logged_in: true, expires_at: NOW + 19 * DAY, account: 'family@example.org' }
					: { logged_in: true }),
			locations: (aid) => (aid === 'nord1' ? NORD_TREE : PROTON_TREE),
			servers: { relays: NL_RELAYS, available: true },
			account: (aid) => (aid === 'proton1'
				? { ok: true, account: { plan: 'Proton VPN Plus', devices_max: 10, devices_used: 3 } }
				: aid === 'proton2'
					? { ok: true, account: { plan: 'Proton Free', devices_max: 1, devices_used: 1 } }
					: { ok: false, error: 'unsupported', code: 'unsupported' }),
			// Moving travel from Family to Work: the pin goes, Germany is not
			// in Work's list as this page's tree has it, nothing needs a yes.
			set_instance_account: (inst, aid, confirm, preview) => (preview
				? { ok: true, preview: true, plan: { set: { locations: [ 'ch' ] }, unset: [ 'fixed_server' ],
					notes: [], needs: [] } }
				: { ok: true }),
			provider_rpc: (pid, method) => (method === 'app_version'
				? { ok: true, builtin: 'linux-vpn-gtk@4.19.1', configured: 'linux-vpn-gtk@4.19.1' }
				: { ok: false, error: 'not asked' }),
			external_ip: { ip: '185.107.56.183', interface: 'burrow' }
		}
	});
	const ctx = Object.create(L.spec);
	const node = ctx.render(await ctx.load());
	ctx.notice = () => ({});
	// The external IP of the connected tunnel, as the page shows it once known.
	ctx.extIp = { key: 'main|NL#112', ip: '185.107.56.183' };
	await ctx.loadAccount('proton1');
	await ctx.loadAccount('proton2');
	ctx.updateStatusBand();
	await new Promise((r) => setTimeout(r, 0));
	if (over)
		await over(ctx, L);
	await new Promise((r) => setTimeout(r, 0));
	return { ctx, node, L };
}

// The Providers tab with nine accounts of eight made-up providers, two of one
// provider (fixtures.mjs FLEET): the case the tab is laid out for. One
// detail is open.
async function fleetPage(run) {
	const L = loadView({ uci: F.fleetUci(), rpc: F.fleetRpc(), plugins: F.fleetPlugins() });
	const ctx = Object.create(L.spec);
	const node = ctx.render(await ctx.load());
	ctx.notice = () => ({});
	await ctx.loadAccount('acme1');
	ctx.showTab('providers');
	ctx.setAccountOpen('acme1', true);
	await new Promise((r) => setTimeout(r, 0));
	if (run)
		await run(ctx, L);
	return { ctx, node, L };
}

// The frame header.ut builds around a view, with the menu the theme's script
// fills in, and footer.ut's line.
function html(body, modal) {
	const menu = [ 'Status', 'System', 'Services', 'Network', 'VPN', 'Logout' ]
		.map((m) => `<li class="dropdown${m === 'VPN' ? ' active' : ''}"><a class="menu" href="#">${m}</a></li>`).join('');
	return `<!DOCTYPE html>
<html lang="en" data-darkmode="false">
<head>
<meta charset="utf-8">
<title>router - burrow - LuCI</title>
<meta name="viewport" content="initial-scale=1.0">
<link rel="stylesheet" href="../cascade.css">
<link rel="stylesheet" media="only screen and (max-device-width: 854px)" href="../mobile.css">
</head>
<body class="lang_en burrow${modal ? ' modal-overlay-active' : ''}" data-page="admin-vpn-burrow">
<header>
<a class="brand" href="#">router</a>
<ul class="nav" id="topmenu">${menu}</ul>
<div id="indicators" class="pull-right"></div>
</header>
<div id="maincontent" class="container">
<div id="view">${body}</div>
<footer><span>Powered by LuCI openwrt-24.10 / OpenWrt 24.10.8</span></footer>
</div>
${modal || ''}
<script>document.querySelectorAll('[data-indeterminate]').forEach(function (e) { e.indeterminate = true; });</script>
</body>
</html>
`;
}

function modalHtml(L) {
	const m = L.modals[L.modals.length - 1];
	return `<div id="modal_overlay"><div class="modal" role="dialog" aria-modal="true"><h4>${esc(m.title)}</h4>${ser(m.children)}</div></div>`;
}

// ── scenes ───────────────────────────────────────────────────────────────
// name, viewport, what to capture (a selector, or the whole page), and what
// to do on the page first.
const D = { width: 1280, height: 900, mobile: false };
const M = { width: 390, height: 844, mobile: true };

const SCENES = [
	{ name: 'overview', vp: D },
	{ name: 'overview-phone', vp: M },
	{ name: 'providers', vp: D, fleet: true },
	{ name: 'providers-phone', vp: M, fleet: true },
	{ name: 'instances', vp: D, clip: '#bw-instances' },
	{ name: 'provider-choice', vp: D, modal: true,
		run: (ctx) => ctx.showAddInstanceModal() },
	// Two accounts of one service on the Providers tab, Family's detail open.
	{ name: 'proton-accounts', vp: D,
		run: (ctx) => { ctx.showTab('providers'); ctx.setAccountOpen('proton2', true); } },
	{ name: 'add-account', vp: D, modal: true,
		run: async (ctx, L) => {
			// The first Proton account kept the service's name, so the name
			// suggested for the next one is "Proton VPN 2".
			L.uciData.burrow.proton1.label = 'Proton VPN';
			await ctx.reloadAccounts();
			ctx.showTab('providers');
			ctx.showAddAccountModal();
			// Proton picked: the name suggested is one no account has yet.
			const sel = byFocus(L.modals[L.modals.length - 1].children, 'add-acct-provider');
			sel.value = 'proton';
			(sel.listeners.change || []).forEach((fn) => fn({ target: sel }));
		} },
	{ name: 'change-account', vp: D, modal: true,
		run: async (ctx) => {
			await ctx.selectInstance('travel');
			await ctx.changeAccount('travel', 'proton1');
		} },
	{ name: 'sign-in', vp: D, modal: true,
		run: (ctx) => ctx.showLoginModal('proton1', '') },
	{ name: 'sign-out', vp: D, modal: true,
		run: (ctx) => ctx.confirmLogout('proton1') },
	{ name: 'location-picker', vp: D, clip: '#bw-connection',
		run: (ctx) => { ctx.poolOpenPanel(); ctx.poolToggleExpand('de'); } },
	{ name: 'location-picker-phone', vp: M, clip: '#bw-connection',
		run: (ctx) => { ctx.poolOpenPanel(); ctx.poolToggleExpand('de'); } },
	{ name: 'location-filter', vp: D, clip: '#bw-connection',
		run: (ctx) => { ctx.poolOpenPanel(); ctx._poolV6Only = true; ctx._poolFilter = 'land'; ctx.poolRenderPanel(); } },
	{ name: 'server-picker', vp: D, clip: '#bw-connection', run: openServerChooser },
	{ name: 'server-picker-phone', vp: M, clip: '#bw-connection', run: openServerChooser },
	{ name: 'routing', vp: D, clip: '#bw-routing' },
	{ name: 'rotation', vp: D, clip: '#bw-rotation' },
	{ name: 'advanced', vp: D, clip: '.bw-advanced',
		run: (ctx) => { findTag(ctx.formNode, 'details').open = true; } },
	{ name: 'nord-instance', vp: D, clip: '#bw-connection',
		run: async (ctx) => { await ctx.selectInstance('media'); } }
];

// The exit set to a specific server, its chooser open on the Netherlands.
function openServerChooser(ctx) {
	ctx.exitMode.value = 'server';
	ctx.updateExitMode();
	ctx.srvOpenPanel();
	ctx._srvExp = { nl: true };
	ctx.srvRenderList();
}

// The element with data-bw-focus `key` under `n`, or null.
function byFocus(n, key) {
	if (n == null || typeof n !== 'object')
		return null;
	if (Array.isArray(n)) {
		for (const c of n) {
			const hit = byFocus(c, key);
			if (hit)
				return hit;
		}
		return null;
	}
	if (n.attrs && n.attrs['data-bw-focus'] === key)
		return n;
	return byFocus(n.children, key);
}

function findTag(n, tag) {
	if (n == null || typeof n !== 'object')
		return null;
	if (Array.isArray(n)) {
		for (const c of n) {
			const r = findTag(c, tag);
			if (r)
				return r;
		}
		return null;
	}
	if (n.tag === tag)
		return n;
	return findTag(n.children, tag);
}

// The sections carry no ids of their own; the rig names them by legend so a
// clip can find them.
function tagSections(ctx) {
	const fs = [];
	const walk = (n) => {
		if (n == null || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.tag === 'fieldset') {
			const legend = (n.children || []).find((c) => c && c.tag === 'legend');
			const t = legend ? JSON.stringify(legend.children) : '';
			const id = /Connection/.test(t) ? 'bw-connection' : /Traffic routing/.test(t) ? 'bw-routing'
				: /VPN instances/.test(t) ? 'bw-instances' : null;
			if (id && !n.attrs.id)
				n.attrs.id = id;
		}
		walk(n.children);
	};
	walk(ctx.formNode);
	walk(ctx.instancesNode);
}

async function main() {
	for (const f of [ 'cascade.css', 'mobile.css' ])
		if (!existsSync(join(HERE, f))) {
			process.stderr.write(`${f} is missing: run sh fetch-theme.sh first\n`);
			process.exit(2);
		}
	mkdirSync(OUT, { recursive: true });
	const manifest = [];
	for (const s of SCENES) {
		const { ctx, node, L } = await (s.fleet ? fleetPage(s.run) : page(s.run));
		tagSections(ctx);
		const file = s.name + '.html';
		writeFileSync(join(OUT, file), html(ser(node), s.modal ? modalHtml(L) : ''));
		manifest.push({ name: s.name, file, viewport: s.vp, clip: s.clip || null, modal: !!s.modal });
	}
	writeFileSync(join(OUT, 'scenes.json'), JSON.stringify(manifest, null, 1));
	const theme = existsSync(join(HERE, 'theme.version')) ? readFileSync(join(HERE, 'theme.version'), 'utf8').trim() : '?';
	process.stdout.write(`rendered ${manifest.length} scenes into out/ (theme ${theme})\n`);
}

main();
