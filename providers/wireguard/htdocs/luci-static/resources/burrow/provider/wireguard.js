// SPDX-License-Identifier: MIT
// The generic WireGuard plugin of luci-app-burrow. There is no sign-in: the
// plugin's part is the provider's settings section, where the user imports
// WireGuard configuration files (picked from disk or pasted), sees what is
// imported and removes a file. Everything goes through the provider's own
// rpc methods; the file's text is sent once, to the import, and the field
// that held it is emptied afterwards. Nothing here ever shows a key: the
// list the provider answers carries none.

'use strict';
'require baseclass';
'require dom';

// The provider's own rules, checked here first so a typo costs no round trip.
var NAME_RE = /^[a-z0-9][a-z0-9_-]{0,23}$/;
var COUNTRY_RE = /^[a-z]{2}$/;
var MAX_BYTES = 65536;

// A name for the file the user picked: its base name, lower-case, with what
// the provider does not accept turned into dashes.
function nameOfFile(fname) {
	var base = String(fname || '').replace(/^.*[\\/]/, '').replace(/\.conf$/i, '').toLowerCase();
	base = base.replace(/[^a-z0-9_-]+/g, '-').replace(/^[-_]+/, '').slice(0, 24).replace(/[-_]+$/, '');
	return NAME_RE.test(base) ? base : '';
}

// The size the provider counts: bytes of UTF-8, not characters.
function bytesOf(text) {
	var n = 0;
	for (var i = 0; i < text.length; i++) {
		var c = text.charCodeAt(i);
		n += (c < 0x80) ? 1 : (c < 0x800) ? 2 : (c >= 0xd800 && c < 0xdc00) ? 4 : (c >= 0xdc00 && c < 0xe000) ? 0 : 3;
	}
	return n;
}

function readFile(file) {
	if (file && typeof file.text === 'function')
		return Promise.resolve(file.text());
	return new Promise(function (resolve, reject) {
		var r = new FileReader();
		r.onload = function () { resolve(String(r.result || '')); };
		r.onerror = function () { reject(r.error); };
		r.readAsText(file);
	});
}

return baseclass.extend({
	contract_version: 2,
	id: 'wireguard',
	label: _('WireGuard'),

	hopModes: {
		standard: { label: _('Standard') }
	},

	features: {},

	dns: {
		config: _('Resolvers from the imported configuration')
	},

	// ── the row on the Providers tab ─────────────────────────────────────

	// The row's short line: how many files are imported, once the list is
	// read; until then the page says what it says for any provider without
	// a sign-in.
	summary: function () {
		if (this.listState === 'failed')
			return _('the imported files could not be listed');
		if (this.listState !== 'ok')
			return null;
		if (!this.fileCount)
			return _('nothing imported yet');
		return (this.fileCount === 1) ? _('1 file imported')
			: _('%d files imported').format(this.fileCount);
	},

	// Import, on the row: opens the detail, where the form is, and puts the
	// keyboard on its first field.
	rowAction: function (api) {
		var self = this;
		return { label: _('Import'), handler: function () {
			api.openDetails();
			if (self.fileEl && self.fileEl.focus)
				self.fileEl.focus();
		} };
	},

	// ── the settings section: import, list, remove ───────────────────────

	renderSettings: function (api) {
		var self = this;
		var nodes = api.nodes;
		this.api = api;
		this.busy = false;
		// Unknown until the list is read: the row says nothing of its own.
		this.listState = null;
		this.fileCount = 0;
		// Which file read is still wanted: each selection and each import
		// takes a new number, and a read that finishes under an older one is
		// dropped, so a slow read can neither replace a newer selection nor
		// put key text back into a form an import has just emptied.
		this.readGen = 0;

		this.listEl = E('div', { class: 'bw-wg-list' });
		this.fileEl = E('input', { type: 'file', accept: '.conf,text/plain',
			change: function (ev) { return self.pickFile(ev); } });
		this.textEl = E('textarea', { class: 'cbi-input-textarea bw-wg-text', rows: 8, wrap: 'off',
			spellcheck: 'false', autocomplete: 'off' });
		this.nameEl = E('input', { type: 'text', class: 'cbi-input-text', maxlength: 24, autocomplete: 'off',
			placeholder: _('home') });
		this.countryEl = E('input', { type: 'text', class: 'cbi-input-text', maxlength: 2, autocomplete: 'off',
			placeholder: _('de') });
		this.cityEl = E('input', { type: 'text', class: 'cbi-input-text', maxlength: 64, autocomplete: 'off' });
		this.msgEl = E('div', { class: 'cbi-value-description bw-wg-msg' });
		this.importBtn = E('button', { class: 'cbi-button cbi-button-add',
			click: function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return self.doImport();
			} }, nodes(_('Import')));

		var field = function (label, el, help) {
			return E('div', { class: 'cbi-value' }, nodes([
				E('label', { class: 'cbi-value-title' }, nodes(label)),
				E('div', { class: 'cbi-value-field' }, nodes(help ? [ el,
					E('div', { class: 'cbi-value-description' }, nodes(help)) ] : [ el ]))
			]));
		};

		var node = E('div', { class: 'bw-wg' }, nodes([
			E('p', {}, nodes(_('Import the WireGuard configuration files (.conf) your VPN service or your own server gives you. Each [Peer] in them becomes a server burrow can connect to and rotate between. The files are kept in a file only root can read, not in the router configuration.'))),
			E('p', {}, nodes(_('All files imported into one account have to share one [Interface]: the same private key, addresses and DNS. A file with another one goes into another WireGuard account; or remove the imported files first, and instances that still use the old key are named then, so you can reset them or replace the key for them.'))),
			this.listEl,
			E('h4', {}, nodes(_('Import a file'))),
			field(_('File'), this.fileEl, _('Or paste the file\'s text below.')),
			field(_('Configuration'), this.textEl, null),
			field(_('Name'), this.nameEl, _('Up to 24 lower-case letters, digits, "-" or "_". Importing a name that exists replaces that file.')),
			field(_('Country'), this.countryEl, _('Two-letter code of the country the server is in, where your traffic leaves the tunnel. The file does not say it.')),
			field(_('City'), this.cityEl, _('Optional. Without one, the file\'s name is used as its location.')),
			E('div', { class: 'cbi-value' }, nodes([ E('div', { class: 'cbi-value-field' }, nodes([ this.importBtn, this.msgEl ])) ]))
		]));
		this.reload();
		return { node: node };
	},

	say: function (msg, bad) {
		this.msgEl.className = 'cbi-value-description bw-wg-msg' + (bad ? ' bw-wg-bad' : '');
		dom.content(this.msgEl, this.api.nodes(msg || ''));
	},

	reload: function () {
		var self = this;
		var api = this.api;
		return Promise.resolve().then(function () { return api.rpc('list'); }).then(function (res) {
			self.renderList(res);
		}).catch(function (e) {
			self.renderList({ ok: false, error: (e && e.message) || String(e) });
		});
	},

	renderList: function (res) {
		var self = this;
		var nodes = this.api.nodes;
		var kids = [];
		this.listState = (res && res.ok === true) ? 'ok' : 'failed';
		this.fileCount = (res && res.ok === true && res.configs) ? res.configs.length : 0;
		if (!res || res.ok !== true) {
			kids.push(E('p', { class: 'bw-wg-bad' }, nodes(_('The imported files could not be listed: %s')
				.format((res && res.error) || _('no response')))));
		} else if (!res.configs || !res.configs.length) {
			kids.push(E('p', {}, nodes(_('Nothing is imported yet.'))));
		} else {
			kids.push(E('p', {}, nodes(_('Interface addresses: %s').format((res.addresses || []).join(', ')))));
			res.configs.forEach(function (c) {
				var place = c.city ? _('%s, %s').format(c.city, String(c.country).toUpperCase())
					: String(c.country).toUpperCase();
				var facts = [ (c.peers === 1) ? _('1 server') : _('%d servers').format(c.peers) ];
				if (c.ipv6)
					facts.push(_('IPv6 on %d').format(c.ipv6));
				if (c.preshared)
					facts.push(_('preshared key on %d').format(c.preshared));
				kids.push(E('div', { class: 'cbi-value bw-wg-row', 'data-name': c.name }, nodes([
					E('label', { class: 'cbi-value-title' }, nodes(c.name)),
					E('div', { class: 'cbi-value-field' }, nodes([
						E('span', {}, nodes(_('%s; %s').format(place, facts.join(', ')))), ' ',
						E('button', { class: 'cbi-button cbi-button-remove',
							click: function (ev) {
								if (ev && ev.preventDefault)
									ev.preventDefault();
								return self.doRemove(c.name);
							} }, nodes(_('Remove')))
					]))
				])));
			});
		}
		dom.content(this.listEl, nodes(kids));
		if (typeof this.api.repaintRow === 'function')
			this.api.repaintRow();
	},

	pickFile: function (ev) {
		var self = this;
		// The file field is disabled while an import runs; a pick that gets
		// through anyway is not read into a form the import is about to
		// empty.
		if (this.busy)
			return Promise.resolve();
		var gen = ++this.readGen;
		var file = ev && ev.target && ev.target.files ? ev.target.files[0] : null;
		if (!file)
			return Promise.resolve();
		if (file.size > MAX_BYTES) {
			this.say(_('The file is larger than 64 KiB; that is not a WireGuard configuration.'), true);
			return Promise.resolve();
		}
		return readFile(file).then(function (text) {
			if (gen !== self.readGen)
				return;
			self.textEl.value = text;
			if (!self.nameEl.value)
				self.nameEl.value = nameOfFile(file.name);
			self.say('');
		}).catch(function () {
			if (gen === self.readGen)
				self.say(_('The file could not be read.'), true);
		});
	},

	// `replaceIdentity`: the user confirmed replacing the identity instances
	// still hold (offerReplace); sent as the provider's explicit override.
	doImport: function (replaceIdentity) {
		var self = this;
		if (this.busy)
			return Promise.resolve();
		var text = String(this.textEl.value || '');
		var name = String(this.nameEl.value || '').trim();
		var country = String(this.countryEl.value || '').trim().toLowerCase();
		var city = String(this.cityEl.value || '').trim();
		if (!text.trim())
			return Promise.resolve(this.say(_('Pick a file or paste its text first.'), true));
		if (bytesOf(text) > MAX_BYTES)
			return Promise.resolve(this.say(_('The text is larger than 64 KiB; that is not a WireGuard configuration.'), true));
		if (!NAME_RE.test(name))
			return Promise.resolve(this.say(_('Give the file a name: up to 24 lower-case letters, digits, "-" or "_", starting with a letter or digit.'), true));
		if (!COUNTRY_RE.test(country))
			return Promise.resolve(this.say(_('Enter the two-letter code of the server\'s country.'), true));
		this.busy = true;
		// A read still running belongs to an earlier choice: it must not
		// change the form under this import, nor after it. No new one can
		// start meanwhile: the file and the text are locked with the button.
		this.readGen++;
		this.setLocked(true);
		this.say(_('Importing…'));
		var api = this.api;
		var args = { name: name, country: country, city: city, text: text };
		if (replaceIdentity === true)
			args.replace_identity = true;
		// A call that throws instead of rejecting still ends in the handlers
		// below, so the button always comes back.
		return Promise.resolve()
			.then(function () { return api.rpcWrite('import', args); })
			.then(function (res) {
				if (!res || res.ok !== true) {
					var users = /\(in use by: ([^)]*)\)$/.exec((res && res.error) || '');
					if (users && replaceIdentity !== true)
						self.offerReplace((res && res.error) || '', users[1].split(/,\s*/));
					else
						self.say((res && res.error) || _('no response'), true);
					return;
				}
				// The text held a private key: it does not stay in the page,
				// and no read finishing late may put a file back.
				self.readGen++;
				self.textEl.value = '';
				self.fileEl.value = '';
				self.nameEl.value = '';
				self.cityEl.value = '';
				var what = (res.peers === 1) ? _('Imported %s with 1 server.').format(res.name)
					: _('Imported %s with %d servers.').format(res.name, res.peers);
				var parts = [ what ];
				if (res.ignored && res.ignored.length)
					parts.push(_('Not used: %s.').format(res.ignored.join(', ')));
				parts.push(_('Refresh the server list to connect to it.'));
				self.say('');
				self.api.notice(parts.join(' '), 'info');
				return self.reload();
			})
			.catch(function (e) {
				self.say(_('The import failed: %s').format((e && e.message) || String(e)), true);
			})
			.then(function () {
				self.busy = false;
				self.setLocked(false);
			});
	},

	setLocked: function (on) {
		this.importBtn.disabled = on;
		this.fileEl.disabled = on;
		this.textEl.disabled = on;
	},

	// The import was refused only because instances still hold the current
	// identity. Usually they do, and resetting or deleting them is the way;
	// but a record can outlive its instance (deleted while the provider could
	// not be loaded, say), so the override is offered, confirmed, with what
	// it means for the instances named.
	offerReplace: function (message, names) {
		var self = this;
		var nodes = this.api.nodes;
		// No prototype: an instance may be named "constructor" or "toString".
		var known = Object.create(null);
		this.api.uci.sections('burrow', 'instance', function (s) { known[s['.name']] = true; });
		var shown = names.map(function (n) {
			return known[n] ? n : _('%s (no longer exists)').format(n);
		});
		var btn = E('button', { class: 'cbi-button cbi-button-negative bw-wg-replace',
			click: function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				if (!window.confirm(_('Replace the WireGuard identity? Instances that used the old identity (%s) get the new one at their next renewal (within a day), or immediately after Reset settings or Delete.').format(names.join(', '))))
					return Promise.resolve();
				return self.doImport(true);
			} }, nodes(_('Replace the identity')));
		this.msgEl.className = 'cbi-value-description bw-wg-msg bw-wg-bad';
		dom.content(this.msgEl, nodes([
			E('div', {}, nodes(message)),
			E('div', {}, nodes(_('Still recorded as using the current identity: %s.').format(shown.join(', ')))),
			btn
		]));
	},

	doRemove: function (name) {
		var self = this;
		if (!window.confirm(_('Remove the imported file %s? Its servers leave the list at the next refresh.').format(name)))
			return Promise.resolve();
		var api = this.api;
		return Promise.resolve().then(function () { return api.rpcWrite('remove', { name: name }); }).then(function (res) {
			if (!res || res.ok !== true) {
				self.api.notice(_('%s could not be removed: %s').format(name, (res && res.error) || _('no response')), 'error');
				return;
			}
			self.api.notice(_('Removed %s. Refresh the server list to drop its servers.').format(name), 'info');
			return self.reload();
		}).catch(function (e) {
			self.api.notice(_('%s could not be removed: %s').format(name, (e && e.message) || String(e)), 'error');
		});
	}
});
