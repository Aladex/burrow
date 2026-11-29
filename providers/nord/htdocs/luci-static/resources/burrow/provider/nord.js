// SPDX-License-Identifier: MIT
// The NordVPN plugin of luci-app-burrow (unofficial; not affiliated with
// Nord Security). It names Nord's hop modes and resolvers, draws the
// sign-in form for the access token and relays it. Everything else on the
// page belongs to the app. Nord declares no options, so there is no
// settings block.

'use strict';
'require baseclass';

// The shape of a NordVPN access token, the same rule the provider module
// applies: checked here first so a typo costs no round trip and no pause.
var TOKEN_RE = /^[0-9a-fA-F]{64}$/;

return baseclass.extend({
	contract_version: 1,
	id: 'nord',
	label: _('NordVPN'),

	hopModes: {
		single: { label: _('Standard') },
		multihop: {
			label: _('Double VPN'),
			description: _('Traffic enters through a server in one country and leaves through a server in another. The country you pick is the exit, where your visible address is; each server row shows where it enters.')
		},
		onion: {
			label: _('Onion over VPN'),
			description: _('Traffic leaves the VPN server through the Tor network. This is noticeably slower, and some sites block Tor exits.'),
			statusNote: _('This tunnel sends its traffic on through the Tor network.')
		}
	},

	features: {},

	dns: {
		standard: _('NordVPN resolvers inside the tunnel'),
		threat: _('NordVPN Threat Protection, which blocks ads and malware')
	},

	// Nord cannot revoke a token from here: it is the dashboard's, and it
	// stays valid until the user revokes it there.
	signOutNote: _('Signing out removes the access token from this router only. It stays valid at NordVPN until you revoke it in your Nord Account dashboard.'),

	// ── sign-in ──────────────────────────────────────────────────────────

	// One step: the access token, masked like any secret.
	renderLogin: function (api) {
		var nodes = api.nodes;
		var enter = function (ev) { if (ev.key === 'Enter') api.submit(); };
		this.tokenEl = E('input', { type: 'password', class: 'cbi-input-password',
			autocomplete: 'off', spellcheck: 'false',
			placeholder: _('64 hexadecimal characters'), keydown: enter });
		var token = this.tokenEl;
		setTimeout(function () { try { token.focus(); } catch (e) {} }, 60);
		return E('div', {}, nodes([
			E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Access token'))), this.tokenEl ])),
			E('div', { class: 'cbi-value-description' },
				nodes(_('Create an access token in your Nord Account dashboard and paste it here. The router keeps it in a file only root can read, to fetch the key for each instance.'))),
			E('div', { class: 'cbi-value-description' }, nodes(this.signOutNote))
		]));
	},

	submitLogin: function (api) {
		var token = ((this.tokenEl && this.tokenEl.value) || '').trim();
		if (!TOKEN_RE.test(token))
			return Promise.resolve({ error: _('Enter the 64-character hexadecimal access token.'), local: true });
		return api.login({ token: token }).then(function (res) {
			if (res.ok === true)
				return { ok: true };
			if (res.next && res.next.step)
				return { next: res.next };
			return { error: res.error || _('no response'),
				retry_after: (typeof res.retry_after === 'number') ? res.retry_after : undefined };
		});
	},

	// ── server rows ──────────────────────────────────────────────────────

	// A Double VPN server enters in another country than it exits in.
	describeServer: function (server, api) {
		if (!server || !server.entry_country || server.entry_country === server.country)
			return [];
		return [ _('via %s').format(api.countryLabel(server.entry_country)) ];
	}
});
