// SPDX-License-Identifier: MIT
// The AirVPN plugin of luci-app-burrow (unofficial; not affiliated with
// AirVPN). It names the provider's hop mode and resolvers, draws the API key
// sign-in and the account line, lists the account's devices with what can be
// done to each, and renders the settings of an instance: its device, the
// entry address and the port. Everything else on the page belongs to the
// app.
//
// An instance runs on one device of the account, the user's choice, and no
// two instances share one. The router answers which device is used by which
// instance (devices_detail); this page never guesses it. A device is added,
// renamed, removed or restored only when the user presses for it, one call
// each, and nothing is sent again on its own.
//
// After a device is added, AirVPN takes a while to make it ready. The list
// is read again every 10 seconds, for at most 3 minutes, while the form or
// the open device list that is waiting for it is on screen: one such loop
// per account in this browser tab. A rate limit ends it at once.

'use strict';
'require baseclass';
'require dom';
'require ui';

// What the router takes as an API key (airvpn/api.uc KEY_RE).
var KEY_RE = /^[A-Za-z0-9]{16,128}$/;
var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
var NAME_MAX = 64;
// The most devices an account may have (airvpn/shapes.uc CAP).
var CAP = 10;
var ENTRIES = [ '1', '3' ];
var PORTS = [ '1637', '47107', '51820' ];
// The one port the first entry address does not offer.
var PORT_ENTRY3 = '51820';
var POLL_MS = 10000;
var POLL_READS = 18;
// A list read this recently is shown again without asking the router.
var LIST_TTL_MS = 60000;

// Where an API key is made.
var API_PAGE = 'https://airvpn.org/apisettings/';

// Per account, for this browser tab: the last list, the question on the
// wire, the loop waiting for a new device, the form and the list drawn.
var accounts = {};

// Leaving the page ends every loop at once: its timer goes and the wait is
// said to be over. A page the browser keeps and shows again (pageshow) gets
// new loops as before.
var leaving = false;
try {
	window.addEventListener('pagehide', function () {
		leaving = true;
		for (var aid in accounts)
			if (accounts[aid].loop && accounts[aid].loop.stop)
				accounts[aid].loop.stop('left');
	});
	window.addEventListener('pageshow', function () { leaving = false; });
} catch (e) {}

function stateOf(aid) {
	if (!accounts[aid])
		accounts[aid] = { list: null, at: 0, asking: null, loop: null, pick: null, form: null, panel: null };
	return accounts[aid];
}

function fmtDate(epoch) {
	try {
		return new Date(epoch * 1000).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
	} catch (e) {
		return new Date(epoch * 1000).toLocaleDateString();
	}
}

// A wait in seconds, in words.
function wait(s) {
	if (typeof s !== 'number' || s <= 0)
		return _('a few minutes');
	if (s < 90)
		return N_(Math.ceil(s), '%d second', '%d seconds').format(Math.ceil(s));
	var m = Math.ceil(s / 60);
	return N_(m, '%d minute', '%d minutes').format(m);
}

// The reason of a refused call, as rpcd relays it.
function reason(res) {
	if (typeof res === 'number')
		return _('the router refused the call (status %d)').format(res);
	return (res && res.error) ? String(res.error) : _('no response');
}

// An answer of devices_detail, or a refusal of the same shape.
function listAnswer(res) {
	if (res && typeof res === 'object' && res.ok === true && Array.isArray(res.devices))
		return { ok: true, devices: res.devices.filter(function (d) {
			return d && typeof d === 'object' && typeof d.id === 'string' && ID_RE.test(d.id);
		}) };
	return { ok: false, error: reason(res), code: (res && res.code) || null,
		retry_after: (res && typeof res.retry_after === 'number') ? res.retry_after : null };
}

function find(list, id) {
	for (var i = 0; list && i < list.length; i++)
		if (list[i].id === id)
			return list[i];
	return null;
}

function nameOf(d) {
	return (d && typeof d.name === 'string' && d.name !== '') ? d.name : (d ? d.id : '');
}

// A device as the page names it: two devices of one name are told apart by
// the end of their ids.
function labelOf(d) {
	return (d && d.name_unique === false) ? _('%s, id ending %s').format(nameOf(d), d.id.slice(-6)) : nameOf(d);
}

// The error classes of a removal (airvpn/devices.uc remove_device) that
// come only before its deletion is sent: invalid_input (a refusal of the
// router or the provider before any request), not_logged_in (no session to
// ask with), unavailable (rpcd could not take its lock) and network (AirVPN
// not reached; one that fails on the deletion itself is answered as
// provider). rate_limited, session_expired and busy may be the answer to the
// deletion too, so they prove nothing about it.
var NOT_SENT = [ 'invalid_input', 'not_logged_in', 'unavailable', 'network' ];

// What the answer of a removal of `name` means, as a notice: [ text, kind ].
// Only a failure that comes before the deletion says that none was sent;
// any other failure, a refusal of the deletion or a lost answer, is said as
// AirVPN's refusal or silence, with the device list to look at.
function removalWords(res, name) {
	if (res && typeof res === 'object' && res.ok === true)
		return res.removed === true
			? [ _('AirVPN removes the device "%s" shortly. Reload the device list in a minute.').format(name), 'info' ]
			: [ _('The device "%s" was not found on the account; nothing was removed.').format(name), 'warning' ];
	if (res && typeof res === 'object' && NOT_SENT.indexOf(res.code) >= 0)
		return [ _('The device "%s" was not removed: %s. Nothing was sent to delete it.')
			.format(name, reason(res)), 'error' ];
	return [ _('AirVPN refused or did not confirm the removal of the device "%s": %s. The device list on the Providers tab shows whether it is still there.')
		.format(name, reason(res)), 'error' ];
}

// Why instance `inst` cannot take device `d`, or null when it can.
function refusalFor(d, inst) {
	if (d.status === 'create')
		return _('being created');
	if (d.removing === true)
		return _('being removed');
	if (d.used_by && d.used_by !== inst)
		return _('used by instance %s').format(d.used_by);
	if (d.name_unique === false)
		return _('rename it first');
	if (d.status !== 'ready')
		return _('not ready');
	return null;
}

// The name a device made for instance `inst` is asked for under: burrow-
// and the instance's name. An instance's name is 1 to 32 letters, digits and
// underscores (burrow.common validate_instance), so the name keeps to the
// device rules; the router checks it again and makes it unique on the
// account (-2, -3 ...).
function instanceDeviceName(inst) {
	return ('burrow-' + String(inst || '')).slice(0, NAME_MAX);
}

// A name the router takes for a device (airvpn/devices.uc valid_name).
function validName(name) {
	return typeof name === 'string' && name.trim() !== '' && name.length <= NAME_MAX && /^[\x20-\x7e]+$/.test(name);
}

return baseclass.extend({
	contract_version: 2,
	id: 'airvpn',
	label: _('AirVPN'),

	hopModes: {
		standard: { label: _('Standard') }
	},

	dns: {
		standard: _('AirVPN (from the device)'),
		fixed: _('AirVPN 10.4.0.1')
	},

	signOutNote: _('Signing out removes the API key from this router and stops this account\'s tunnels. The devices stay on your AirVPN account.'),

	// ── sign-in ──────────────────────────────────────────────────────────

	renderLogin: function (api) {
		var nodes = api.nodes;
		var enter = function (ev) { if (ev.key === 'Enter') api.submit(); };
		this.keyEl = E('input', { type: 'password', class: 'cbi-input-password', id: 'bw-airvpn-key',
			autocomplete: 'off', spellcheck: 'false', keydown: enter });
		var el = this.keyEl;
		setTimeout(function () { try { el.focus(); } catch (e) {} }, 60);
		return E('div', {}, nodes([
			E('div', { class: 'bw-field' }, nodes([ E('label', { for: 'bw-airvpn-key' }, nodes(_('API key'))), this.keyEl ])),
			E('div', { class: 'cbi-value-description' },
				nodes(_('Create an API key in the AirVPN Client Area and paste it here. The router keeps it in a file only root can read.'))),
			E('p', {}, nodes(E('a', { href: API_PAGE, target: '_blank', rel: 'noopener noreferrer' },
				nodes(_('Open the API page of the AirVPN Client Area')))))
		]));
	},

	// The key goes once, as { token }; the field is emptied as soon as the
	// router has answered, whatever it answered, so the key does not stay in
	// the page.
	submitLogin: function (api) {
		var el = this.keyEl;
		var key = ((el && el.value) || '').trim();
		if (!KEY_RE.test(key))
			return Promise.resolve({ error: _('An API key is 16 to 128 letters or digits.'), local: true });
		var forget = function () {
			if (el)
				el.value = '';
		};
		return Promise.resolve(api.login({ token: key })).then(function (res) {
			forget();
			if (res && res.ok === true)
				return { ok: true };
			if (res && res.next && res.next.step)
				return { next: res.next };
			return { error: reason(res),
				retry_after: (res && typeof res.retry_after === 'number') ? res.retry_after : undefined };
		}, function (e) {
			forget();
			throw e;
		});
	},

	// An account whose plan ran out: the API key still holds, the tunnels
	// stop connecting. The page adds Sign out next to it.
	statusAction: function (action, api) {
		if (action !== 'account_expired')
			return null;
		return {
			label: _('Check again'),
			detail: _('the AirVPN plan has expired'),
			explain: _('Renew the plan in the AirVPN Client Area; until then the tunnels cannot connect. burrow checks the account again every few hours, or now with Check again.'),
			handler: function () {
				var page = this;
				var say = function (why) {
					api.notice(_('The account could not be checked: %s').format(why), 'error');
				};
				return api.refreshSession().then(function (res) {
					if (!res || res.ok === false || res.error)
						say(reason(res));
				}, function (e) {
					say((e && e.message) || e);
				}).then(function () {
					return page.refreshStatus();
				});
			}
		};
	},

	// ── the account line ─────────────────────────────────────────────────

	// The plan, its expiry and the connections in use. The devices are
	// counted where they are listed and added, from the list shown there.
	renderAccount: function (info) {
		if (!info)
			return null;
		var parts = [];
		if (info.plan === 'Premium')
			parts.push(_('Premium'));
		else if (info.plan === 'Free')
			parts.push(_('Free'));
		if (typeof info.expires_at === 'number' && info.expires_at > 0)
			parts.push(_('until %s').format(fmtDate(info.expires_at)));
		var s = /^([0-9]+) of ([0-9]+)$/.exec(String(info.session_count || ''));
		if (s)
			parts.push(_('%d of %d connections in use').format(+s[1], +s[2]));
		return parts.length ? parts.join(', ') : null;
	},

	// ── the device list, shared by the form and the account's list ───────

	// The account's devices: the last list when it is recent and `fresh` is
	// not asked for, else one question to the router (never two at once).
	// Every answer is drawn in the form and the list on screen.
	devices: function (api, fresh) {
		var self = this;
		var st = stateOf(api.account.id);
		if (!fresh && st.list && Date.now() - st.at < LIST_TTL_MS)
			return Promise.resolve(st.list);
		if (st.asking)
			return st.asking;
		st.asking = Promise.resolve(api.rpc('devices_detail')).then(listAnswer, function (e) {
			return { ok: false, error: (e && e.message) || String(e), code: null };
		}).then(function (res) {
			st.asking = null;
			st.failed = res.ok ? null : res;
			if (res.ok) {
				st.list = res;
				st.at = Date.now();
			}
			self.publish(st, res);
			return res;
		});
		return st.asking;
	},

	// What the router answered, drawn where it is shown.
	publish: function (st, res) {
		if (st.form)
			this.fillForm(st.form, res);
		if (st.panel)
			this.fillPanel(st.panel, res);
		this.paintButtons(st);
	},

	// A device the router has just added, shown as being created until the
	// next list says otherwise: no request is made for it.
	addLocal: function (st, id, name) {
		if (!st.list || find(st.list.devices, id))
			return;
		st.list.devices.push({ id: id, name: name || '', status: 'create', name_unique: true, used_by: null,
			removing: false, restorable: false });
		this.publish(st, st.list);
	},

	// The line under the form and the list.
	say: function (st, text) {
		if (st.form)
			dom.content(st.form.note, st.form.api.nodes(text || ''));
		if (st.panel)
			dom.content(st.panel.note, st.panel.api.nodes(text || ''));
	},

	// How many devices the list shown has, or null without one.
	count: function (st) {
		return (st.list && st.list.ok) ? st.list.devices.length : null;
	},

	// Add and Create: pressable only while no device is being waited for and
	// the account has room for one more, with the count beside them.
	paintButtons: function (st) {
		var n = this.count(st);
		var full = n != null && n >= CAP;
		var busy = !!(st.loop || st.creating);
		var line = (n == null) ? '' : full
			? _('The account has %d devices, AirVPN\'s maximum: remove one before adding another.').format(CAP)
			: _('%d of %d devices on the account.').format(n, CAP);
		var signedOut = !!(st.failed && st.failed.code === 'not_logged_in');
		[ st.form, st.panel ].forEach(function (w) {
			if (!w || !w.add)
				return;
			w.add.disabled = busy || full || signedOut;
			dom.content(w.count, w.api.nodes(signedOut ? '' : line));
		});
	},

	// Whether anything that waits for the new device is on screen.
	watched: function (st) {
		if (leaving)
			return false;
		var form = st.form, panel = st.panel;
		return !!((form && form.api.onScreen(form.node)) || (panel && panel.box.open && panel.api.onScreen(panel.box)));
	},

	// Ask for a new device. `forInstance`: the instance whose form asked,
	// which then takes the device once it is ready.
	createDevice: function (api, forInstance) {
		var self = this;
		var st = stateOf(api.account.id);
		if (st.loop || st.creating)
			return Promise.resolve(null);
		st.creating = true;
		this.paintButtons(st);
		this.say(st, _('Asking AirVPN for a new device…'));
		// A device made from an instance's form is named after it; one added
		// from the device list gets a name of burrow's own.
		var args = forInstance ? { name: instanceDeviceName(forInstance) } : {};
		return Promise.resolve(api.rpcWrite('create_device', args)).then(function (res) {
			st.creating = false;
			if (!res || res.ok !== true || typeof res.id !== 'string' || !ID_RE.test(res.id)) {
				var why = reason(res);
				if (res && res.code === 'rate_limited')
					why += ' ' + _('Try again in %s.').format(wait(res.retry_after));
				self.say(st, _('The device was not created: %s').format(why));
				self.paintButtons(st);
				return null;
			}
			var name = (typeof res.name === 'string' && res.name) ? res.name : res.id;
			st.pick = forInstance ? { id: res.id, instance: forInstance } : null;
			self.addLocal(st, res.id, name);
			self.watch(api, st, res.id, name, res.renamed === false);
			return res;
		}, function (e) {
			st.creating = false;
			self.say(st, _('The device was not created: %s').format((e && e.message) || e));
			self.paintButtons(st);
			return null;
		});
	},

	// The one loop of the account: the list read again every 10 seconds
	// until the device is ready, for at most 18 reads, while it is watched.
	// It ends at the first read that fails: a rate limit says when to try
	// again, any other failure is said in the router's words. The router
	// has already tried a failed request again by then, and a session or a
	// store that cannot be read does not come back within 10 seconds, so a
	// further read would only spend a request; Reload asks again.
	watch: function (api, st, id, name, unnamed) {
		var self = this;
		var loop = { id: id, name: name, reads: 0, timer: null };
		var stop = function (why, res) {
			clearTimeout(loop.timer);
			loop.timer = null;
			if (st.loop !== loop)
				return;
			st.loop = null;
			self.paintButtons(st);
			self.say(st, self.ended(st, loop, why, res));
		};
		loop.stop = stop;
		st.loop = loop;
		this.paintButtons(st);
		var waiting = _('AirVPN is creating the device %s. The list is read again every 10 seconds, for up to 3 minutes.').format(name);
		if (unnamed)
			waiting += ' ' + _('It could not be named: rename it in the Client Area before an instance uses it.');
		this.say(st, waiting);
		var tick = function () {
			loop.timer = null;
			if (st.loop !== loop)
				return;
			if (!self.watched(st))
				return stop('left');
			loop.reads++;
			self.devices(api, true).then(function (res) {
				if (st.loop !== loop)
					return;
				if (!res.ok)
					return stop(res.code === 'rate_limited' ? 'rate' : 'failed', res);
				var d = find(res.devices, id);
				if (d && d.status === 'ready')
					return stop('ready', res);
				if (!d)
					return stop('gone', res);
				if (loop.reads >= POLL_READS)
					return stop('timeout', res);
				// The page may have been left while the answer was on the way.
				if (!self.watched(st))
					return stop('left');
				loop.timer = setTimeout(tick, POLL_MS);
			});
		};
		if (!this.watched(st))
			return stop('left');
		loop.timer = setTimeout(tick, POLL_MS);
	},

	// What the end of a loop says; a ready device is chosen in the form of
	// the instance it was made for, when that form is the one shown.
	ended: function (st, loop, why, res) {
		var name = loop.name;
		if (why === 'ready') {
			var pick = st.pick, form = st.form;
			if (pick && pick.id === loop.id && form && !form.held && form.inst === pick.instance) {
				form.value = loop.id;
				form.made = loop.id;
				this.fillForm(form, st.list);
				form.api.markDirty('device');
				st.pick = null;
				return _('The device %s is ready and chosen for this instance. Save to use it.').format(name);
			}
			return _('The device %s is ready.').format(name);
		}
		if (why === 'rate')
			return _('AirVPN is limiting requests, so the list is not read again for now. Try again in %s.').format(wait(res && res.retry_after));
		if (why === 'failed')
			return _('The device list could not be read: %s. AirVPN may still be creating the device %s; press Reload in the device list to look again.')
				.format(reason(res), name);
		if (why === 'gone')
			return _('The device %s is no longer on the account.').format(name);
		if (why === 'left')
			return _('The list was not read again while this page was out of sight. Press Reload in the device list to see the device %s.').format(name);
		return _('The device %s was not ready after 3 minutes. Press Reload in the device list to look again.').format(name);
	},

	// After a save or a new registration, which devices are used changes:
	// the next look asks the router again.
	instanceSaved: function (api, info) {
		var st = stateOf(api.account.id);
		st.list = null;
		if (st.pick && info && st.pick.instance === info.instance)
			st.pick = null;
		if (st.panel && st.panel.box.open)
			this.devices(api, true);
	},

	// ── the account's devices, on the Providers tab ──────────────────────

	renderSettings: function (api) {
		var self = this;
		var nodes = api.nodes;
		var st = stateOf(api.account.id);
		var panel = { api: api };
		panel.count = E('span', { class: 'bw-airvpn-count' });
		panel.list = E('div', { class: 'bw-airvpn-devices' });
		panel.note = E('p', { class: 'bw-airvpn-note', 'aria-live': 'polite' });
		panel.add = E('button', { type: 'button', class: 'cbi-button cbi-button-add', 'data-bw-focus': 'airvpn-add',
			click: function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return self.addDevice();
			} }, nodes(_('Add a device')));
		panel.reload = E('button', { type: 'button', class: 'cbi-button', 'data-bw-focus': 'airvpn-reload',
			click: function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return self.devices(api, true);
			} }, nodes(_('Reload')));
		// Set apart from the account's own Rename and Remove above it; the
		// actions come first, so a phone reaches them without scrolling past
		// every device.
		panel.box = E('details', { class: 'bw-more', style: 'margin-top:1em' }, nodes([
			E('summary', { class: 'bw-more-summary', 'data-bw-focus': 'airvpn-devices' }, nodes(_('Devices on the account'))),
			E('div', { class: 'bw-airvpn-actions', style: 'margin:.4em 0' }, nodes([ panel.add, ' ', panel.reload, ' ', panel.count ])),
			E('p', { class: 'bw-airvpn-hint' }, nodes(_('A new device is created on your AirVPN account at once.'))),
			panel.note,
			panel.list
		]));
		// Listed when opened, not with the page: it asks AirVPN.
		panel.box.addEventListener('toggle', function () {
			if (panel.box.open)
				self.devices(api, false);
		});
		this.panelBox = panel.box;
		this.listEl = panel.list;
		this.addBtn = panel.add;
		this.reloadBtn = panel.reload;
		this.panel = panel;
		st.panel = panel;
		// A list built after the last answer shows that answer.
		if (st.list)
			this.fillPanel(panel, st.list);
		this.paintButtons(st);
		return { node: E('div', { class: 'bw-airvpn-settings' }, nodes([ panel.box ])) };
	},

	// Add a device from the list (no instance takes it on its own).
	addDevice: function () {
		return this.panel ? this.createDevice(this.panel.api, null) : Promise.resolve(null);
	},

	fillPanel: function (panel, res) {
		var self = this;
		var nodes = panel.api.nodes;
		var st = stateOf(panel.api.account.id);
		st.failed = res.ok ? null : res;
		if (!res.ok) {
			dom.content(panel.list, nodes(E('p', { class: res.code === 'not_logged_in' ? 'bw-airvpn-signin' : 'bw-err' },
				nodes(res.code === 'not_logged_in' ? _('Sign in to see and manage the devices of this account.')
					: _('The devices could not be listed: %s').format(res.error)))));
			return;
		}
		dom.content(panel.list, nodes(res.devices.map(function (d) { return self.deviceRow(panel, d); })));
	},

	// One device: its name, what it is doing and what it is used by, and
	// the actions the router allows for it.
	deviceRow: function (panel, d) {
		var self = this;
		var api = panel.api;
		var nodes = api.nodes;
		var state;
		if (d.removing === true)
			state = d.restorable === true
				? _('Removal not sent yet: Restore gives it back its name.')
				: _('AirVPN is removing it. If it is still listed tomorrow, remove it in the Client Area.');
		else if (d.status === 'create')
			state = _('AirVPN is creating it');
		else if (d.status !== 'ready')
			state = _('in a state burrow does not know');
		else if (d.used_by)
			state = _('ready, used by instance %s').format(d.used_by);
		else
			state = _('ready, not used by any instance on this router');
		if (d.name_unique === false && d.removing !== true)
			state += '; ' + _('another device has the same name, so no instance can use either until one is renamed');
		var button = function (key, cls, label, fn) {
			return E('button', { type: 'button', class: 'cbi-button ' + cls, 'data-bw-focus': 'airvpn-' + key + ':' + d.id,
				click: function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					return fn();
				} }, nodes(label));
		};
		var acts = [], apart = null;
		if (d.removing === true) {
			if (d.restorable === true && !d.used_by) {
				acts.push(button('restore', 'cbi-button-action', _('Restore'), function () { return self.restore(api, d); }));
				// Remove on a line of its own, away from Restore.
				apart = button('rm', 'cbi-button-remove', _('Remove device'), function () { return self.askRemove(api, d); });
			}
		} else if (d.status !== 'create') {
			acts.push(button('rename', 'cbi-button-neutral', _('Rename device'), function () { return self.askRename(api, d); }));
			if (d.status === 'ready' && !d.used_by)
				acts.push(button('rm', 'cbi-button-remove', _('Remove device'), function () { return self.askRemove(api, d); }));
		}
		var spaced = [];
		acts.forEach(function (a, i) {
			if (i)
				spaced.push(' ');
			spaced.push(a);
		});
		// The name on a line of its own, then its state and its actions:
		// a name may be as long as 64 characters.
		return E('div', { class: 'bw-airvpn-device', 'data-device': d.id,
			style: 'padding:.5em 0;border-top:1px solid rgba(128,128,128,.25)' }, nodes([
			E('strong', { class: 'bw-airvpn-name', style: 'word-break:break-all' }, nodes(labelOf(d))),
			E('div', { class: 'bw-airvpn-state' }, nodes(state)),
			acts.length ? E('div', { class: 'bw-airvpn-acts', style: 'margin-top:.3em' }, nodes(spaced)) : '',
			apart ? E('div', { class: 'bw-airvpn-acts', style: 'margin-top:.8em' }, nodes(apart)) : ''
		]));
	},

	// The answer of a device action, said; the list is read again.
	after: function (api, res, done, failed) {
		var st = stateOf(api.account.id);
		st.list = null;
		if (res && res.ok === true)
			api.notice(done, 'info', 6000);
		else
			api.notice(failed.format(reason(res)), 'error');
		return this.devices(api, true);
	},

	// A call that did not reach the router, or whose answer was lost on the
	// way back: said, never sent again.
	lost: function (api, text, e) {
		api.notice(text.format((e && e.message) || e || _('no response')), 'error');
	},

	// The dialogs' headings are fixed words: a device's name, which AirVPN
	// supplies, is only ever text inside the dialog.
	askRemove: function (api, d) {
		var self = this;
		var nodes = api.nodes;
		ui.showModal(_('Remove device?'), [
			E('p', {}, nodes(_('Remove the device "%s" from your AirVPN account?').format(labelOf(d)))),
			E('p', {}, nodes(_('burrow first gives it a name that marks it as being removed, then asks AirVPN to delete it. This cannot be undone, and anything else that uses this device, a phone or another router, stops connecting.'))),
			E('div', { class: 'right' }, nodes([
				E('button', { type: 'button', class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { type: 'button', class: 'cbi-button cbi-button-negative', click: function () {
					ui.hideModal();
					return Promise.resolve(api.removeDevice(d.id)).then(function (res) {
						var w = removalWords(res, labelOf(d));
						stateOf(api.account.id).list = null;
						api.notice(w[0], w[1], w[1] === 'info' ? 6000 : undefined);
						return self.devices(api, true);
					}, function (e) {
						var w = removalWords({ error: (e && e.message) || String(e) }, labelOf(d));
						api.notice(w[0], w[1]);
					});
				} }, nodes(_('Remove device')))
			]))
		]);
	},

	askRename: function (api, d) {
		var self = this;
		var nodes = api.nodes;
		var field = E('input', { type: 'text', class: 'cbi-input-text', id: 'bw-airvpn-name', maxlength: String(NAME_MAX),
			value: nameOf(d) });
		var err = E('p', { class: 'bw-err' });
		ui.showModal(_('Rename device'), [
			E('div', { class: 'bw-field' }, nodes([
				E('label', { for: 'bw-airvpn-name' }, nodes(_('New name for the device "%s"').format(labelOf(d)))), field ])),
			err,
			E('div', { class: 'right' }, nodes([
				E('button', { type: 'button', class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { type: 'button', class: 'cbi-button cbi-button-action', click: function () {
					var name = String(field.value || '').trim();
					if (!validName(name)) {
						dom.content(err, nodes(_('A device name is 1 to 64 printable characters on one line, without accented letters.')));
						return;
					}
					ui.hideModal();
					return Promise.resolve(api.rpcWrite('rename_device', { id: d.id, name: name })).then(function (res) {
						return self.after(api, res, _('The device is now named "%s".').format(name),
							_('The device was not renamed: %s'));
					}, function (e) {
						self.lost(api, _('The router did not answer the rename: %s. Reload the device list to see whether the device was renamed.'), e);
					});
				} }, nodes(_('Rename')))
			]))
		]);
	},

	restore: function (api, d) {
		var self = this;
		return Promise.resolve(api.rpcWrite('restore_device', { id: d.id })).then(function (res) {
			return self.after(api, res, _('The device is named "%s" again and can be used.').format((res && res.name) || d.id),
				_('The device was not restored: %s'));
		}, function (e) {
			self.lost(api, _('The router did not answer the restore: %s. Reload the device list to see whether the device was named back.'), e);
		});
	},

	// ── settings of an instance: its device, the entry and the port ──────

	renderInstanceSettings: function (api) {
		var self = this;
		var nodes = api.nodes;
		var st = stateOf(api.account.id);
		var reg = (typeof api.registration === 'function') ? api.registration() : null;
		var held = (reg && reg.present === true && typeof reg.id === 'string' && ID_RE.test(reg.id)) ? reg.id : null;
		var saved = api.get('device') || '';
		var made = api.get('device_made') || '';
		var form = { api: api, inst: api.section('device'), held: held, value: held || saved,
			made: (made && made === saved) ? made : '', choices: {} };
		form.note = E('p', { class: 'cbi-value-description bw-airvpn-note', 'aria-live': 'polite' });
		form.sel = null;
		form.current = null;
		form.add = null;
		form.change = null;
		var fields;
		if (held) {
			// What the instance is registered with, as words: only Change
			// device changes it.
			form.current = E('strong', { class: 'bw-airvpn-current', style: 'word-break:break-all;margin-right:.6em' });
			if (typeof api.reregister === 'function')
				form.change = E('button', { type: 'button', class: 'cbi-button cbi-button-action', 'data-bw-focus': 'airvpn-change',
					click: function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						return self.askChange(form);
					} }, nodes(_('Change device')));
			fields = [ form.current, form.change || '', form.note ];
		} else {
			// As wide as its longest label: the reason a device cannot be
			// chosen is in it.
			form.sel = E('select', { class: 'cbi-input-select', id: 'bw-airvpn-device', 'data-bw-focus': 'airvpn-device',
				style: 'width:auto;max-width:100%' });
			form.sel.addEventListener('change', function () {
				form.value = form.sel.value;
				form.picked = true;
				api.markDirty('device');
			});
			form.add = E('button', { type: 'button', class: 'cbi-button cbi-button-add', 'data-bw-focus': 'airvpn-create',
				click: function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					return self.createDevice(api, form.inst);
				} }, nodes(_('Create a new device for this instance')));
			// On a line of its own: beside the button it breaks mid-sentence
			// on a phone.
			form.count = E('div', { class: 'bw-airvpn-count' });
			// Said when no device of the account can be this instance's.
			form.free = E('div', { class: 'bw-airvpn-free' });
			fields = [ form.sel, ' ', form.add, form.free, form.count,
				E('p', { class: 'bw-airvpn-hint' }, nodes(_('A new device is created on your AirVPN account at once. If this form is not saved, the device stays on the account unused; the device list on the Providers tab removes it.'))),
				form.note ];
		}
		form.node = E('div', {}, nodes([
			api.row(_('AirVPN device'), fields,
				(held ? _('The device this instance is registered with. Change device switches it: the tunnel goes down meanwhile.')
					: _('Choose a ready one, or create a new one; the device list on the Providers tab renames and removes them.')) +
					' ' + _('Each instance needs its own AirVPN device: the device holds its WireGuard key.'),
				held ? null : 'bw-airvpn-device'),
			this.entryRow(api, form),
			this.portRow(api, form)
		]));
		this.deviceSel = form.sel;
		this.currentEl = form.current;
		this.createBtn = form.add;
		this.changeBtn = form.change;
		this.formNote = form.note;
		st.form = form;
		this.fillForm(form, st.list || { ok: true, devices: [] });
		if (st.loop)
			dom.content(form.note, nodes(_('AirVPN is creating the device %s. The list is read again every 10 seconds, for up to 3 minutes.').format(st.loop.name)));
		this.paintButtons(st);
		this.devices(api, false);
		return {
			node: form.node,
			validate: function () { return self.validate(form); },
			collect: function () { self.collect(form); }
		};
	},

	entryRow: function (api, form) {
		var nodes = api.nodes;
		form.entry = E('select', { class: 'cbi-input-select', id: 'bw-airvpn-entry', 'data-bw-focus': 'airvpn-entry' }, nodes([
			E('option', { value: '1' }, nodes(_('Entry 1'))),
			E('option', { value: '3' }, nodes(_('Entry 3')))
		]));
		var v = api.get('entry');
		form.entry.value = (ENTRIES.indexOf(v) >= 0) ? v : '1';
		var self = this;
		form.entry.addEventListener('change', function () {
			self.paintPorts(form);
			api.markDirty('entry');
		});
		this.entrySel = form.entry;
		return api.row(_('Entry'), [ form.entry ],
			_('Which of the server\'s entry addresses the tunnel connects to. Entry 3 is another address of the same server, for networks that block the first one.'),
			'bw-airvpn-entry');
	},

	portRow: function (api, form) {
		var nodes = api.nodes;
		form.ports = PORTS.map(function (p) { return E('option', { value: p }, nodes(p)); });
		form.port = E('select', { class: 'cbi-input-select', id: 'bw-airvpn-port', 'data-bw-focus': 'airvpn-port' }, nodes(form.ports));
		var v = api.get('port');
		form.port.value = (PORTS.indexOf(v) >= 0) ? v : '1637';
		form.port.addEventListener('change', function () { api.markDirty('port'); });
		this.portSel = form.port;
		this.paintPorts(form);
		return api.row(_('Port'), [ form.port ],
			_('The UDP port of the tunnel: 1637 by default. Port 51820 is available on entry 3 only.'),
			'bw-airvpn-port');
	},

	// An option element's value, as a browser gives it.
	paintPorts: function (form) {
		var three = form.entry.value === '3';
		form.ports.forEach(function (o) {
			o.disabled = (o.value === PORT_ENTRY3) && !three;
		});
	},

	// The device select from a list answer: every device, the ones the
	// instance cannot take disabled with the reason; a chosen device the
	// list does not show stays chosen and is marked. A registered instance
	// shows its device by name.
	fillForm: function (form, res) {
		var nodes = form.api.nodes;
		var listed = res && res.ok ? res.devices : [];
		this.listNote(form, res);
		if (form.held) {
			var mine = find(listed, form.held);
			dom.content(form.current, nodes(mine ? labelOf(mine) : form.held));
			return;
		}
		var opts = [ E('option', { value: '' }, nodes(_('Choose a device'))) ];
		form.choices = {};
		// An instance with no device yet gets the first one it can take,
		// until the user picks one: a choice it has to save, so the form is
		// marked once it is built.
		var first = (res && res.ok) ? listed.filter(function (d) { return !refusalFor(d, form.inst); })[0] : null;
		if (!form.value && !form.picked && first) {
			form.value = first.id;
			var api = form.api;
			Promise.resolve().then(function () { api.markDirty('device'); });
		}
		// Nothing free: said beside Create.
		dom.content(form.free, nodes((res && res.ok && !first)
			? _('No device of the account is free for this instance: create a new one.') : ''));
		listed.forEach(function (d) {
			var why = refusalFor(d, form.inst);
			var label = labelOf(d);
			if (why)
				label = _('%s (%s)').format(label, why);
			else if (d.used_by === form.inst)
				label = _('%s (%s)').format(label, _('this instance'));
			form.choices[d.id] = { name: labelOf(d), why: why };
			opts.push(E('option', { value: d.id, disabled: why ? '' : null }, nodes(label)));
		});
		if (form.value && !form.choices[form.value] && res && res.ok) {
			form.choices[form.value] = { name: form.value, why: _('no longer on the account') };
			opts.push(E('option', { value: form.value, disabled: '' },
				nodes(_('%s (%s)').format(form.value, _('no longer on the account')))));
		} else if (form.value && !form.choices[form.value]) {
			opts.push(E('option', { value: form.value }, nodes(form.value)));
		}
		dom.content(form.sel, nodes(opts));
		form.sel.value = form.value;
	},

	// A list the router could not give is said under the device, for a
	// registered instance too; a later list takes the words away. While a
	// new device is waited for, the wait says it instead.
	listNote: function (form, res) {
		var nodes = form.api.nodes;
		if (res && !res.ok && !this.deviceWaiting(form)) {
			dom.content(form.note, nodes(_('The devices could not be listed: %s').format(res.error)));
			form.listFailed = true;
		} else if (res && res.ok && form.listFailed) {
			dom.content(form.note, nodes(''));
			form.listFailed = false;
		}
	},

	deviceWaiting: function (form) {
		return !!stateOf(form.api.account.id).loop;
	},

	validate: function (form) {
		if (form.entry.value !== '3' && form.port.value === PORT_ENTRY3)
			return _('Port 51820 is available on entry 3 only.');
		if (form.held)
			return null;
		var v = form.sel.value;
		if (!v)
			return _('Choose an AirVPN device for this instance, or create a new one: each instance needs its own.');
		var c = v ? form.choices[v] : null;
		if (c && c.why)
			return _('The device %s cannot be used: %s. Choose another one.').format(c.name, c.why);
		return null;
	},

	// The device and its marker only for an instance without a
	// registration: a registered one changes its device with Change device
	// alone. The marker stays only on the device made in this form.
	collect: function (form) {
		var api = form.api;
		if (!form.held) {
			var v = form.sel.value || '';
			api.set('device', v);
			api.set('device_made', (form.made && v === form.made) ? v : '');
		}
		api.set('entry', form.entry.value === '1' ? '' : form.entry.value);
		api.set('port', form.port.value === '1637' ? '' : form.port.value);
	},

	// Change device: the question, then the page's new registration on the
	// device chosen (its registration cleared, then a full apply). The
	// button waits for a device that can be used.
	askChange: function (form) {
		var api = form.api;
		var nodes = api.nodes;
		var opts = [ E('option', { value: '', disabled: '' }, nodes(_('Choose a device'))) ];
		var list = stateOf(api.account.id).list;
		var listed = (list && list.ok) ? list.devices : [];
		var usable = {};
		listed.forEach(function (d) {
			if (d.id === form.held)
				return;
			var why = refusalFor(d, form.inst);
			if (!why)
				usable[d.id] = true;
			opts.push(E('option', { value: d.id, disabled: why ? '' : null },
				nodes(why ? _('%s (%s)').format(labelOf(d), why) : labelOf(d))));
		});
		var sel = E('select', { class: 'cbi-input-select', id: 'bw-airvpn-change-device' }, nodes(opts));
		sel.value = '';
		var err = E('p', { class: 'bw-err' });
		var go = E('button', { type: 'button', class: 'cbi-button cbi-button-action', click: function () {
			var v = sel.value;
			if (!v || usable[v] !== true) {
				dom.content(err, nodes(_('Choose the device the instance is to use.')));
				return;
			}
			ui.hideModal();
			return api.reregister({ device: v, device_made: '' });
		} }, nodes(_('Change device')));
		go.disabled = true;
		sel.addEventListener('change', function () { go.disabled = usable[sel.value] !== true; });
		var mine = find(listed, form.held);
		// Nothing to choose: why, in the router's words when the list failed.
		var st = stateOf(api.account.id);
		var none = null;
		if (!(list && list.ok))
			none = st.failed
				? _('The devices could not be listed: %s. Nothing can be chosen until the list is read; Reload in the device list on the Providers tab asks again.').format(reason(st.failed))
				: _('The device list has not been read yet; close this and try again in a moment.');
		else if (!Object.keys(usable).length)
			none = _('No other device of the account can be used now. Add one in the device list on the Providers tab.');
		if (none)
			dom.content(err, nodes(none));
		// What the networks do meanwhile, when the form knows the instance's
		// kill switch.
		var ks = api.uci ? api.uci.get(api.config, form.inst, 'killswitch') : undefined;
		var meanwhile = (ks === '1') ? _('Until then the kill switch keeps its networks offline.')
			: (ks === '0') ? _('Until then its networks use your internet connection without the VPN.')
				: _('Until then its networks are without the VPN, or blocked if the kill switch is on.');
		ui.showModal(_('Change device'), [
			E('p', {}, nodes(_('The tunnel goes down while burrow switches the device: the registration of %s is cleared, then the instance connects again with the device you choose.').format(form.inst) + ' ' + meanwhile)),
			E('p', {}, nodes(_('The device "%s" stays on your AirVPN account; the device list on the Providers tab removes it if you no longer need it.').format(mine ? labelOf(mine) : form.held))),
			E('div', { class: 'bw-field' }, nodes([ E('label', { for: 'bw-airvpn-change-device' }, nodes(_('New device'))), sel ])),
			err,
			E('div', { class: 'right' }, nodes([
				E('button', { type: 'button', class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				go
			]))
		]);
	},

	// ── the delete and move questions ────────────────────────────────────

	// The device the instance is registered with may be removed from the
	// account once the core has deleted or moved the instance. The box is
	// ticked only for a device this form made for the instance; the removal
	// goes to the account the instance was on, named by the api the page
	// bound to it when it asked. Deleting an instance asks nothing of
	// AirVPN unless the box is ticked, and the question says so.
	instanceDialog: function (kind, api, info) {
		var reg = info && info.registration;
		var nothing = _('AirVPN is asked nothing about this instance\'s device.');
		if (!reg || reg.present !== true || typeof reg.id !== 'string' || !ID_RE.test(reg.id))
			return (kind === 'delete') ? { atProvider: nothing } : null;
		if ((reg.provider && reg.provider !== 'airvpn') || (reg.account && reg.account !== api.account.id))
			return null;
		var id = reg.id;
		var made = api.uci.get(api.config, info.instance, api.option('device_made')) || '';
		var st = stateOf(api.account.id);
		var d = st.list && st.list.ok ? find(st.list.devices, id) : null;
		var name = d ? labelOf(d) : id;
		return {
			atProvider: _('AirVPN is asked nothing about its device unless you tick the box below.'),
			box: {
				label: _('Also remove the device "%s" from your AirVPN account').format(name),
				checked: made === id,
				on: _('Removing a device from your AirVPN account cannot be undone: anything else that uses it stops connecting.'),
				off: _('The device stays on your AirVPN account.'),
				confirm: (kind === 'delete') ? _('Delete instance and device') : _('Change account and remove device')
			},
			done: function (checked) {
				st.list = null;
				if (!checked) {
					api.notice(_('The device "%s" stays on your AirVPN account. You can remove it in the device list on the Providers tab.').format(name), 'info', 8000);
					return;
				}
				return Promise.resolve(api.removeDevice(id)).then(function (res) {
					var w = removalWords(res, name);
					api.notice(w[0], w[1], w[1] === 'info' ? 8000 : undefined);
				}, function (e) {
					var w = removalWords({ error: (e && e.message) || String(e) }, name);
					api.notice(w[0], w[1]);
				});
			}
		};
	}
});
