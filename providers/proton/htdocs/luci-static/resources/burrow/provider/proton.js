// SPDX-License-Identifier: MIT
// The Proton VPN plugin of luci-app-burrow (unofficial; not affiliated with
// Proton AG). It names Proton's hop modes, features and resolver, draws the
// sign-in form and runs the sign-in, and renders the client version setting.
// Everything else on the page belongs to the app.
//
// The sign-in runs in this page: the password is turned into an SRP proof
// here (srp.js, with bcrypt) and never reaches the router; rpcd relays the
// steps to the provider module unchanged.

'use strict';
'require baseclass';
'require dom';

function loadScript(url) {
	return new Promise(function (resolve, reject) {
		var el = document.createElement('script');
		el.src = url;
		el.onload = function () { resolve(); };
		el.onerror = function () { reject(new Error('failed to load ' + url)); };
		document.head.appendChild(el);
	});
}

// What the router said, as a refusal for the app's sign-in dialog.
function refusal(res) {
	return { error: (res && res.error) || _('no response'),
		retry_after: (res && typeof res.retry_after === 'number') ? res.retry_after : undefined };
}

return baseclass.extend({
	contract_version: 2,
	id: 'proton',
	label: _('Proton VPN'),

	hopModes: {
		standard: { label: _('Standard') },
		secure_core: {
			label: _('Secure Core'),
			description: _('Traffic enters through a Proton-owned server in a privacy-friendly country before it leaves in the country you pick. It is slower, and there are fewer servers.')
		},
		tor: {
			label: _('Tor'),
			description: _('Traffic leaves the VPN server through the Tor network. This is noticeably slower, and some sites block Tor exits.'),
			statusNote: _('This tunnel sends its traffic on through the Tor network.')
		}
	},

	// The transports beside UDP.
	transports: {
		tls: { label: _('Stealth (TLS)') },
		tcp: { label: _('TCP') }
	},

	features: {
		p2p: { label: _('P2P'), badge: _('P2P') },
		streaming: { label: _('Streaming'), badge: _('streaming') },
		free: { label: _('Free'), badge: _('free') }
	},

	dns: {
		standard: _('Proton resolver inside the tunnel')
	},

	// ── sign-in ──────────────────────────────────────────────────────────

	// LuCI's loader cannot pull in a UMD bundle, so the crypto files are
	// injected as plain scripts the first time a sign-in is attempted.
	loadCrypto: function () {
		if (window.ProtonSRP)
			return Promise.resolve(window.ProtonSRP);
		return loadScript(L.resource('burrow/provider/proton/vendor/bcrypt.js'))
			.then(function () { return loadScript(L.resource('burrow/provider/proton/srp.js')); })
			.then(function () {
				if (!window.ProtonSRP)
					throw new Error('srp.js loaded but ProtonSRP is undefined');
				return window.ProtonSRP;
			});
	},

	isCodeStep: function (step) {
		return step === 'totp' || step === 'second_factor';
	},

	// The form for the current step: the credentials first, and the code
	// field only once Proton says it is needed. Asking for a code up front
	// misleads the many accounts that have none.
	renderLogin: function (api) {
		var nodes = api.nodes;
		var enter = function (ev) { if (ev.key === 'Enter') api.submit(); };
		var kids, focus;
		if (this.isCodeStep(api.step)) {
			this.totpEl = E('input', { type: 'text', class: 'cbi-input-text',
				placeholder: '123456', inputmode: 'numeric', maxlength: '8',
				autocomplete: 'one-time-code', style: 'max-width:9em', keydown: enter });
			kids = [
				E('p', {}, nodes(api.state.user
					? _('Password accepted for %s. This account has two-factor authentication.').format(api.state.user)
					: _('This account has two-factor authentication.'))),
				E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Two-factor code'))), this.totpEl ])),
				E('div', { class: 'cbi-value-description' },
					nodes(_('A wrong code can simply be typed again; the password step is not repeated.')))
			];
			focus = this.totpEl;
		} else {
			this.userEl = E('input', { type: 'text', class: 'cbi-input-text',
				placeholder: 'user@proton.me', autocomplete: 'username',
				value: api.state.user || '', keydown: enter });
			this.passEl = E('input', { type: 'password', class: 'cbi-input-password',
				autocomplete: 'current-password', keydown: enter });
			kids = [
				E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Proton username'))), this.userEl ])),
				E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Password'))), this.passEl ])),
				E('div', { class: 'cbi-value-description' },
					nodes(_('The password stays in this browser: the sign-in is worked out here, and the password never reaches the router.')))
			];
			focus = api.state.user ? this.passEl : this.userEl;
		}
		setTimeout(function () { try { focus.focus(); } catch (e) {} }, 60);
		return E('div', {}, nodes(kids));
	},

	submitLogin: function (api) {
		if (this.isCodeStep(api.step))
			return this.submitTotp(api);
		return this.submitCredentials(api);
	},

	// The two SRP round trips in one press: /auth/info for the parameters,
	// the proof computed here, then /auth. The answer is signed in, a code
	// step, or a refusal.
	submitCredentials: function (api) {
		var username = (this.userEl.value || '').trim();
		var password = this.passEl.value || '';
		if (!username || !password)
			return Promise.resolve({ error: _('Enter the username and password.'), local: true });
		api.state.user = username;

		var SRP;
		return this.loadCrypto().then(function (srp) {
			SRP = srp;
			return api.login({ step: 'info', username: username });
		}).then(function (res) {
			if (!res.next || res.next.step !== 'proof' || !res.next.data)
				return refusal(res);
			var d = res.next.data;
			return SRP.prepareLogin({
				version: d.version, username: username, password: password,
				saltBase64: d.salt, modulusBase64: d.modulus,
				serverEphemeralBase64: d.server_ephemeral
			}).then(function (proofs) {
				return api.login({ step: 'proof', username: username, srp_session: d.srp_session,
					client_ephemeral: proofs.clientEphemeral, client_proof: proofs.clientProof })
					.then(function (res2) {
						var code = res2.next && res2.next.step === 'totp';
						if (res2.ok !== true && !code)
							return refusal(res2);
						var data = (code ? res2.next.data : res2.data) || {};
						// Mutual authentication: a server that cannot prove it
						// knows the verifier does not get a trusted session.
						if (data.server_proof &&
						    !SRP.verifyServerProof(proofs.expectedServerProof, data.server_proof))
							throw new Error(_('The server proof did not verify, so the sign-in was stopped.'));
						return code ? { next: { step: 'totp' } } : { ok: true };
					});
			});
		});
	},

	// The second factor. A wrong code leaves the pending session alone at
	// the router, so the user can type it again without redoing the SRP.
	submitTotp: function (api) {
		var self = this;
		var code = (this.totpEl.value || '').trim();
		if (!/^[0-9]{6,8}$/.test(code))
			return Promise.resolve({ error: _('Enter the 6-digit code from your authenticator.'), local: true });
		return api.login({ step: 'totp', code: code }).then(function (res) {
			if (res.ok === true)
				return { ok: true };
			self.totpEl.value = '';
			return refusal(res);
		});
	},

	// ── server rows and the account ──────────────────────────────────────

	// A Secure Core server enters in another country than it exits in.
	describeServer: function (server, api) {
		if (!server || !server.entry_country || server.entry_country === server.country)
			return [];
		return [ _('via %s').format(api.countryLabel(server.entry_country)) ];
	},

	// Two separate facts, deliberately not phrased as one budget: the count
	// is the WireGuard configurations registered on the account, the
	// allowance is the plan's simultaneous-device number, and whether Proton
	// charges the one against the other is not established.
	renderAccount: function (info) {
		if (!info)
			return null;
		if (info.devices_max == null)
			return info.plan || null;
		var used = (info.devices_used != null) ? info.devices_used : null;
		var parts = [ info.plan || '' ];
		parts.push(used == null ? _('? configurations')
			: N_(used, '%d configuration', '%d configurations').format(used));
		parts.push(N_(info.devices_max, 'up to %d device', 'up to %d devices').format(info.devices_max));
		return parts.join(', ');
	},

	// ── settings: the client version ─────────────────────────────────────

	// One sentence, inside the disclosure: 5003 is the code this setting
	// fixes, and the other two a failing sign-in returns are not.
	CLIENT_VERSION_HELP: _('Change this only when Proton answers a sign-in with Code 5003, "this version of the app is no longer supported". Code 2028 and Code 8002 are not fixed here.'),

	// The client version Proton is told (x-pm-appversion), in the detail of
	// the Proton row: it matters exactly when somebody is looking at a sign-in
	// that has just failed. A select, not a text box: the only values worth
	// sending are ones that exist, and a typo would be stored, ignored by the
	// router and shown back as if it had applied.
	renderSettings: function (api) {
		var self = this;
		this.api = api;
		var nodes = api.nodes;
		this.appVerList = [];
		this.appVerCurrent = '';
		this.appVerBuiltIn = '';
		this.appVerSaved = '';
		this.appVerSel = E('select', { class: 'cbi-input-select bw-appver-list',
			'data-bw-focus': 'appver-select', 'aria-label': _('Client version') });
		this.appVerSel.addEventListener('change', function () {
			api.markDirty('app_version');
			self.syncClientVersionSummary();
		});
		this.appVerBtn = E('button', { class: 'cbi-button bw-appver-fetch',
			'data-bw-focus': 'appver-fetch',
			click: L.bind(this.handleFetchClientVersions, this) },
			nodes(_('Fetch versions')));
		this.appVerNote = E('div', { class: 'cbi-value-description bw-appver-note' },
			nodes(this.CLIENT_VERSION_HELP));
		this.appVerSummary = E('summary', { class: 'bw-more-summary',
			'data-bw-focus': 'appver-summary' });
		this.appVerBox = E('details', { class: 'bw-more' }, nodes([
			this.appVerSummary,
			E('div', { class: 'bw-verrow' }, nodes([ this.appVerSel, this.appVerBtn ])),
			this.appVerNote
		]));
		this.syncClientVersion();
		// The built-in version, so the "built into the package" option can
		// name it before anybody presses anything. A local call: it makes no
		// request to Proton.
		Promise.resolve(api.rpc('app_version')).then(function (res) {
			if (res && res.ok && res.builtin && res.builtin !== self.appVerBuiltIn) {
				self.appVerBuiltIn = res.builtin;
				self.fillClientVersions(self.appVerSel.value);
			}
		}).catch(function () {});
		return {
			node: this.appVerBox,
			validate: L.bind(this.validateSettings, this),
			collect: L.bind(this.collectSettings, this),
			reset: L.bind(this.resetSettings, this)
		};
	},

	// Back on uci, except an option the page says holds a newer edit (the
	// user changed it while a save of the previous one ran). The saved value
	// is read again either way: it is what the list keeps offering.
	resetSettings: function (keep) {
		if (Array.isArray(keep) && keep.indexOf('app_version') >= 0) {
			this.appVerSaved = this.api.get('app_version') || '';
			this.fillClientVersions(this.appVerSel.value);
			return;
		}
		this.syncClientVersion();
	},

	// The summary says which version is in force, so the disclosure does
	// not have to be opened to find out.
	syncClientVersionSummary: function () {
		if (!this.appVerSummary || !this.appVerSel)
			return;
		var labels = this.appVerLabels || new Map();
		var v = this.appVerSel.value || '';
		var shown = labels.has(v) ? labels.get(v) : (v || this.builtInLabel());
		dom.content(this.appVerSummary,
			this.api.nodes(_('Client version reported to Proton: %s').format(shown)));
	},

	// The label for "no override": it names the version when the page knows
	// it. A router that does not say leaves the label unnumbered rather than
	// guessing: claiming a version that is not the one being sent is the one
	// thing this control must never do.
	builtInLabel: function () {
		return this.appVerBuiltIn
			? _('Built into the package (%s)').format(this.appVerBuiltIn)
			: _('Built into the package');
	},

	// Re-read what uci holds and put the control back on it: every path that
	// rebuilds the form from uci calls this, so a discarded choice really
	// goes away and a saved one is what the control shows next.
	syncClientVersion: function () {
		this.appVerSaved = this.api.get('app_version') || '';
		this.fillClientVersions(this.appVerSaved);
	},

	// The options: the built-in version, whatever uci holds, the choice on
	// the control (`keep`) and whatever the last fetch returned, in that
	// order and de-duplicated. The first three are unconditional, so the
	// control stays a real choice without a fetch, and neither the stored
	// value nor an unsaved choice is ever dropped because a fetched list
	// does not name it: the control would silently show something else. A
	// Set and a Map, not plain objects, because a value can be "toString".
	fillClientVersions: function (keep) {
		var self = this;
		var opts = [], seen = new Set();
		this.appVerLabels = new Map();
		var labels = this.appVerLabels;
		var add = function (v, label) {
			if (seen.has(v))
				return;
			seen.add(v);
			var shown = label ||
				((v === self.appVerCurrent) ? _('%s (current release)').format(v) : v);
			labels.set(v, shown);
			opts.push(E('option', { value: v }, self.api.nodes(shown)));
		};
		add('', this.builtInLabel());
		if (this.appVerSaved)
			add(this.appVerSaved);
		if (keep)
			add(keep);
		(this.appVerList || []).forEach(function (v) { add(v); });
		dom.content(this.appVerSel, this.api.nodes(opts));
		this.appVerSel.value = seen.has(keep) ? keep : '';
		this.syncClientVersionSummary();
	},

	// Ask which client versions the official Linux app has released. Only
	// ever from the button: it leaves the router's network. It fills a list
	// and nothing more; the selection is not touched, on success or failure.
	handleFetchClientVersions: function (ev) {
		var self = this;
		if (ev && ev.preventDefault)
			ev.preventDefault();
		if (this.appVerBusy)
			return Promise.resolve();
		this.appVerBusy = true;
		var btn = this.appVerBtn;
		var nodes = this.api.nodes;
		if (btn) {
			btn.disabled = true;
			dom.content(btn, nodes([ E('span', { class: 'spinning' }), ' ', _('Fetching…') ]));
		}
		dom.content(this.appVerNote, nodes(_('Asking the official client\'s repository…')));
		var done = function () {
			self.appVerBusy = false;
			if (btn) {
				btn.disabled = false;
				dom.content(btn, nodes(_('Fetch versions')));
			}
		};
		return Promise.resolve(this.api.rpc('client_versions')).then(function (res) {
			done();
			res = res || {};
			if (res.ok === true)
				self.renderClientVersions({ versions: res.versions || [], current: res.current,
					builtin: res.builtin, error: res.message || null });
			else
				self.renderClientVersions({ versions: [], error: res.error || _('no response') });
		}).catch(function (err) {
			done();
			self.renderClientVersions({ versions: [],
				error: (err && err.message) ? err.message : ('' + err) });
		});
	},

	// Draw what came back. A failed fetch keeps whatever the list held, so
	// pressing the button while upstream is down cannot empty a list that was
	// already there, and the selection is carried across either way.
	renderClientVersions: function (res) {
		var nodes = this.api.nodes;
		var list = res.versions || [];
		this.appVerCurrent = res.current || '';
		if (res.builtin)
			this.appVerBuiltIn = res.builtin;
		if (list.length)
			this.appVerList = list;
		this.fillClientVersions(this.appVerSel.value);

		if (!list.length) {
			dom.content(this.appVerNote, nodes(E('span', { class: 'bw-err' },
				nodes(res.error
					? _('Could not retrieve the version list: %s').format(res.error)
					: _('Could not retrieve the version list.')))));
			return;
		}
		var note = res.current
			? _('The official client currently ships %s. Pick a version and press Save; nothing changes until you do.').format(res.current)
			: _('Pick a version and press Save; nothing changes until you do.');
		if (res.error)
			note += ' ' + _('Part of the list could not be retrieved: %s').format(res.error);
		dom.content(this.appVerNote, nodes(note));
	},

	// Why a malformed value is not saved at all: the router would store it,
	// ignore it, and keep sending the built-in version. The page would show
	// an override that is not in force, for a setting somebody is editing
	// because sign-ins are failing. The rule is the option's declaration, the
	// one the router applies. Said next to the control too, because the
	// notice is at the top of the page.
	validateSettings: function () {
		var v = (this.appVerSel.value || '').trim();
		if (v === '' || this.api.valid('app_version', v))
			return null;
		var msg = _('The Proton client version must look like linux-vpn-gui@6.2.0, or be empty to use the version built into the package. The router would ignore "%s" and keep sending the built-in version, so it was not saved.')
			.format(v);
		dom.content(this.appVerNote, [ E('span', { class: 'bw-err' }, this.api.nodes(msg)) ]);
		return msg;
	},

	collectSettings: function () {
		this.api.set('app_version', (this.appVerSel.value || '').trim());
	}
});
