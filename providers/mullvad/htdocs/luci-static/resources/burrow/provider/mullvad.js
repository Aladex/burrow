// SPDX-License-Identifier: MIT
// The Mullvad VPN plugin of luci-app-burrow (unofficial; not affiliated with
// Mullvad VPN AB). It names Mullvad's hop modes, resolvers and relay tag,
// draws the account-number sign-in, says what an account without time left
// needs, and renders the provider settings: the port of a single-hop
// connection and the account's devices. Everything else on the page belongs
// to the app.

'use strict';
'require baseclass';
'require dom';
'require rpc';

// The instances, whose registrations say which device is whose (the core's
// own rpcd method, in luci-app-burrow's ACL). The account's devices,
// removing one and refreshing its session go through the page's `api`,
// which is bound to the account this plugin object renders.
var callInstances = rpc.declare({ object: 'burrow', method: 'instances' });

// An account id as the core gives them out (burrow.common
// validate_account_id).
var ACCOUNT_RE = /^[a-z][a-z0-9]{1,15}[0-9]{1,5}$/;

var NUMBER_RE = /^[0-9]{16}$/;
// Mullvad's WireGuard port ranges, the same the provider module checks.
var PORT_RANGES = [ [ 53, 53 ], [ 123, 123 ], [ 4000, 33433 ], [ 33565, 51820 ], [ 52001, 60000 ] ];

function inPortRanges(p) {
	for (var i = 0; i < PORT_RANGES.length; i++)
		if (p >= PORT_RANGES[i][0] && p <= PORT_RANGES[i][1])
			return true;
	return false;
}

function fmtDate(epoch) {
	if (!epoch)
		return '?';
	try {
		return new Date(epoch * 1000).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
	} catch (e) {
		return new Date(epoch * 1000).toLocaleDateString();
	}
}

return baseclass.extend({
	contract_version: 2,
	id: 'mullvad',
	label: _('Mullvad VPN'),

	hopModes: {
		standard: { label: _('Standard') },
		multihop: {
			label: _('Multihop'),
			description: _('Traffic enters through one relay and leaves through another.')
		}
	},

	// The transport beside UDP; `limit` says why a hop mode cannot use it.
	transports: {
		tcp: {
			label: _('TCP'),
			limit: _('Multihop picks the exit relay by its UDP port, which TCP does not carry: choose UDP, or the Standard hop mode.')
		}
	},

	features: {
		owned: { label: _('Mullvad-owned') }
	},

	dns: {
		standard: _('Mullvad resolver inside the tunnel'),
		block_ads: _('Mullvad resolver, blocking ads'),
		block_trackers: _('Mullvad resolver, blocking trackers'),
		block_malware: _('Mullvad resolver, blocking malware'),
		block_ads_trackers: _('Mullvad resolver, blocking ads and trackers'),
		block_ads_trackers_malware: _('Mullvad resolver, blocking ads, trackers and malware'),
		block_adult: _('Mullvad resolver, blocking adult content'),
		block_gambling: _('Mullvad resolver, blocking gambling'),
		block_social: _('Mullvad resolver, blocking social media'),
		block_all: _('Mullvad resolver, blocking everything it can')
	},

	signOutNote: _('Signing out removes the account number from this router. The devices its instances registered stay on the account until the instances are deleted or you remove the devices.'),

	// ── sign-in ──────────────────────────────────────────────────────────

	renderLogin: function (api) {
		var nodes = api.nodes;
		var enter = function (ev) { if (ev.key === 'Enter') api.submit(); };
		this.numberEl = E('input', { type: 'password', class: 'cbi-input-password',
			inputmode: 'numeric', autocomplete: 'off', spellcheck: 'false',
			placeholder: _('16 digits'), keydown: enter });
		var el = this.numberEl;
		setTimeout(function () { try { el.focus(); } catch (e) {} }, 60);
		return E('div', {}, nodes([
			E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Account number'))), this.numberEl ])),
			E('div', { class: 'cbi-value-description' },
				nodes(_('The account number is your Mullvad sign-in. The router keeps it in a file only root can read, and each instance registers one of the account\'s five devices.')))
		]));
	},

	submitLogin: function (api) {
		var n = ((this.numberEl && this.numberEl.value) || '').replace(/[\s-]/g, '');
		if (!NUMBER_RE.test(n))
			return Promise.resolve({ error: _('Enter the 16-digit account number.'), local: true });
		return api.login({ account_number: n }).then(function (res) {
			if (res.ok === true)
				return { ok: true };
			if (res.next && res.next.step)
				return { next: res.next };
			return { error: res.error || _('no response'),
				retry_after: (typeof res.retry_after === 'number') ? res.retry_after : undefined };
		});
	},

	// An account without time left: the sign-in still holds, the tunnels
	// stop connecting. The page shows this instead of a sign-in prompt.
	// The page adds Sign out next to it, for using another account.
	statusAction: function (action, api) {
		if (action !== 'account_expired')
			return null;
		return {
			label: _('Check again'),
			detail: _('no time left on the account'),
			explain: _('Add time to the account at mullvad.net; until then the tunnels cannot connect. burrow checks the account again every few hours, or now with Check again.'),
			handler: function () {
				var page = this;
				var say = function (why) {
					api.notice(_('The account could not be checked: %s').format(why), 'error');
				};
				return api.refreshSession().then(function (res) {
					if (!res || res.ok === false || res.error)
						say((res && res.error) || _('no response'));
				}, function (e) {
					say((e && e.message) || e);
				}).then(function () {
					return page.refreshStatus();
				});
			}
		};
	},

	// The account line of the status card.
	renderAccount: function (info) {
		if (!info)
			return null;
		var parts = [];
		if (info.expires_at)
			parts.push(_('paid until %s').format(fmtDate(info.expires_at)));
		if (info.devices_max != null)
			parts.push(_('%s of %s devices').format(info.devices_used != null ? info.devices_used : '?', info.devices_max));
		return parts.length ? parts.join(', ') : null;
	},

	// ── settings: the port, and the account's devices ────────────────────

	// The port is an option of each instance: it is in the instance's form,
	// saved, validated and discarded with it.
	renderInstanceSettings: function (api) {
		this.instApi = api;
		this.portEl = E('input', { type: 'number', class: 'cbi-input-text', min: '1', max: '65535',
			id: 'bw-mullvad-port', placeholder: '51820', style: 'width:8em', 'data-bw-focus': 'mullvad-port' });
		this.portEl.addEventListener('input', function () { api.markDirty('port'); });
		this.loadPort();
		return {
			// A row of the instance form, like the form's own fields.
			node: api.row(_('Port'), [ this.portEl ],
				_('The port of a standard connection of the selected instance: 51820, or any of Mullvad\'s 53, 123, 4000-33433, 33565-51820 and 52001-60000. Multihop uses the exit relay\'s own port. It has no effect over TCP.'),
				'bw-mullvad-port'),
			validate: L.bind(this.validatePort, this),
			collect: L.bind(function () { api.set('port', (this.portEl.value || '').trim()); }, this)
		};
	},

	// The account's devices, on the provider's row.
	renderSettings: function (api) {
		var self = this;
		var nodes = api.nodes;
		this.api = api;
		this.devicesEl = E('div', { class: 'bw-mullvad-devices' });
		this.devicesBox = E('details', { class: 'bw-more' }, nodes([
			E('summary', { class: 'bw-more-summary', 'data-bw-focus': 'mullvad-devices' },
				nodes(_('Devices on the account'))),
			this.devicesEl
		]));
		// Listed when opened, not with the page: it asks Mullvad.
		this.devicesBox.addEventListener('toggle', function () {
			if (self.devicesBox.open)
				self.loadDevices();
		});
		return {
			node: E('div', { class: 'bw-mullvad-settings' }, nodes([ this.devicesBox ]))
		};
	},

	loadPort: function () {
		var v = this.instApi.get('port');
		this.portEl.value = (v == null) ? '' : String(v);
	},

	validatePort: function () {
		var v = (this.portEl.value || '').trim();
		if (v === '')
			return null;
		var n = /^[0-9]+$/.test(v) ? parseInt(v, 10) : NaN;
		if (this.instApi.valid('port', v) && inPortRanges(n))
			return null;
		return _('The Mullvad port must be 51820 or one of 53, 123, 4000-33433, 33565-51820 and 52001-60000; "%s" is not.').format(v);
	},

	// The account's devices, with the instance of this router each one
	// belongs to. A device of another router or phone can be removed here to
	// free its slot; one an instance here uses is removed by deleting that
	// instance, which takes its tunnel down first. Which devices are this
	// router's comes from the instances' registrations: when they cannot be
	// read, the list is shown without Remove, since any row could be one a
	// tunnel here runs on.
	loadDevices: function () {
		var self = this;
		var nodes = this.api.nodes;
		dom.content(this.devicesEl, nodes(E('p', { class: 'cbi-value-description' }, nodes(_('Asking Mullvad…')))));
		return Promise.all([
			this.api.devices(),
			this.owners()
		]).then(function (r) {
			var res = r[0] || {};
			if (res.ok !== true || !Array.isArray(res.devices)) {
				dom.content(self.devicesEl, nodes(E('p', { class: 'bw-err' },
					nodes(_('The devices could not be listed: %s').format(res.error || _('no response'))))));
				return;
			}
			self.renderDevices(res.devices, r[1]);
		}).catch(function (e) {
			dom.content(self.devicesEl, nodes(E('p', { class: 'bw-err' },
				nodes(_('The devices could not be listed: %s').format((e && e.message) || e)))));
		});
	},

	// { owner: { <device id>: <instance> } } from the instances' registrations,
	// or { error } when they cannot be read. Which devices are this router's
	// is known only from whole records: a named instance whose registration
	// says plainly that it has none, or that it holds a device. Only a valid
	// account other than this one excuses a record (its device is on that
	// account); another provider's device is never on this account. A record
	// whose account is missing or malformed, or when this account is not
	// known, may be this account's: its device is protected. Anything else —
	// no registration state, a device without an id, an unnamed instance —
	// leaves it unknown, and the caller shows the list without Remove.
	owners: function () {
		var mine = (this.api && this.api.account && ACCOUNT_RE.test(this.api.account.id || ''))
			? this.api.account.id : null;
		return callInstances().then(function (res) {
			if (!res || typeof res !== 'object' || res.error || !Array.isArray(res.instances))
				return { error: (res && res.error) || _('the router sent no list of its instances') };
			var owner = {};
			var unusable = function (name) {
				return { error: _('the router sent no usable registration for instance "%s"').format(name) };
			};
			for (var i = 0; i < res.instances.length; i++) {
				var st = res.instances[i];
				if (!st || typeof st !== 'object' || typeof st.instance !== 'string' || st.instance === '')
					return { error: _('the router sent an instance it could not describe') };
				var reg = st.registration;
				if (!reg || typeof reg !== 'object' || typeof reg.present !== 'boolean')
					return unusable(st.instance);
				// Said plainly to hold no registration: the instance has no device.
				if (!reg.present)
					continue;
				if (typeof reg.provider !== 'string' || reg.provider === '')
					return unusable(st.instance);
				// Another provider's device is never on this account.
				if (reg.provider !== 'mullvad')
					continue;
				// Another Mullvad account's: only when both are known.
				if (mine && typeof reg.account === 'string' && ACCOUNT_RE.test(reg.account) && reg.account !== mine)
					continue;
				if (typeof reg.id !== 'string' || reg.id === '')
					return unusable(st.instance);
				owner[reg.id] = st.instance;
			}
			return { owner: owner };
		}, function (e) {
			return { error: (e && e.message) || String(e) };
		});
	},

	renderDevices: function (devices, own) {
		var self = this;
		var nodes = this.api.nodes;
		var owner = (own && own.owner) || null;
		var rows = devices.map(function (d) {
			var mine = owner ? owner[d.id] : null;
			return E('div', { class: 'cbi-value bw-mullvad-device' }, nodes([
				E('span', { class: 'cbi-value-title' }, nodes(d.name || d.id)),
				E('div', { class: 'cbi-value-field' }, nodes([
					E('span', {}, nodes(mine
						? _('instance %s on this router').format(mine)
						: (d.created_at ? _('added %s').format(fmtDate(d.created_at)) : ''))),
					(mine || !owner) ? '' : E('button', { type: 'button', class: 'cbi-button cbi-button-remove',
						'data-bw-focus': 'mullvad-rm:' + d.id,
						click: function (ev) {
							if (ev && ev.preventDefault)
								ev.preventDefault();
							return self.removeDevice(d);
						} }, nodes(_('Remove')))
				]))
			]));
		});
		var head = [ E('p', { class: 'cbi-value-description' }, nodes(
			_('%d of 5 devices in use. Deleting an instance removes its device.').format(devices.length))) ];
		if (!owner)
			head.push(E('p', { class: 'bw-err' }, nodes(
				_('Which of these devices this router uses could not be read (%s), so none can be removed here. Try again, or remove a device in your Mullvad account.').format(own && own.error))));
		dom.content(this.devicesEl, nodes(head.concat(rows)));
	},

	// Asked again right before removing: an instance may have registered
	// this very device since the list was drawn.
	removeDevice: function (d) {
		var self = this;
		var name = d.name || d.id;
		if (!window.confirm(_('Remove the device "%s" from the Mullvad account? Whatever uses it stops connecting.').format(name)))
			return Promise.resolve();
		return this.owners().then(function (own) {
			if (own.error) {
				self.api.notice(_('The device was not removed: which devices this router uses could not be read (%s).').format(own.error), 'error');
				return self.loadDevices();
			}
			if (own.owner[d.id]) {
				self.api.notice(_('The device "%s" was not removed: instance %s on this router uses it. Delete that instance instead.').format(name, own.owner[d.id]), 'error');
				return self.loadDevices();
			}
			return self.api.removeDevice(d.id).then(function (res) {
				if (!res || res.ok !== true)
					self.api.notice(_('The device could not be removed: %s').format((res && res.error) || _('no response')), 'error');
				else
					self.api.notice(_('The device "%s" was removed from the account.').format(name), 'info', 5000);
				return self.loadDevices();
			});
		}).catch(function (e) {
			self.api.notice(_('The device could not be removed: %s').format((e && e.message) || e), 'error');
		});
	},

	// ── server rows ──────────────────────────────────────────────────────
	// Nothing to add: the relay's city and name say where it is, and the
	// owned tag is a declared feature the page shows itself.
});
