// SPDX-License-Identifier: MIT
// The AdGuard VPN plugin of luci-app-burrow (unofficial; not affiliated with
// AdGuard Software Ltd). It names the provider's hop mode, resolvers and
// free tag, runs the sign-in with a code confirmed in a browser, says what
// a sign-in still in progress needs, renders the account line and the
// connection settings of an instance. Everything else on the page belongs
// to the app.
//
// The sign-in: the router asks the service for a code (`start`), this page
// shows it with a link to the service's sign-in page, and asks the router
// whether it was confirmed (`poll`) every `interval` seconds while the
// dialog is open. No password and no token reaches the browser: only the
// code the user is to confirm. Closing the dialog does not end the sign-in:
// the router goes on asking by itself, and Show code (`resume`) shows the
// same code again.

'use strict';
'require baseclass';
'require dom';

// The answer rpcd gives for a refused step, as a refusal for the app's
// sign-in dialog.
function refusal(res) {
	return { error: (res && res.error) || _('no response'),
		retry_after: (res && typeof res.retry_after === 'number') ? res.retry_after : undefined };
}

// The code step's data as the provider answers it, or null when it is not
// one: a code, a link to an https page, a whole expiry and interval.
function codeData(d) {
	if (!d || typeof d !== 'object' || typeof d.user_code !== 'string' || d.user_code === '' ||
	    typeof d.expires_at !== 'number' || typeof d.interval !== 'number' || d.interval < 1)
		return null;
	return d;
}

// The page the code is confirmed on: the one that carries the code, else
// the plain one; only an https address is ever made a link.
function signInPage(d) {
	var https = function (u) { return (typeof u === 'string' && /^https:\/\/[^\s"<>]+$/.test(u)) ? u : null; };
	return https(d.verification_uri_complete) || https(d.verification_uri);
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

// Seconds as m:ss.
function clock(s) {
	var sec = s % 60;
	return Math.floor(s / 60) + ':' + (sec < 10 ? '0' : '') + sec;
}

// Whole seconds until the code of a run expires (0 once it has).
function secondsLeft(run) {
	return Math.max(0, Math.ceil(run.expiresAt - Date.now() / 1000));
}

// The words the router's option parser takes for off; anything else, the
// absence included, leaves post-quantum key exchange on.
var OFF_WORDS = [ '0', 'false', 'no', 'off' ];

// The TLS fingerprints the router takes, the default first. Any other value
// falls back to the default there, so it is shown as the default here.
var TLS_PROFILES = [ 'chrome', 'firefox', 'safari', 'okhttp' ];

return baseclass.extend({
	contract_version: 2,
	id: 'adguard',
	label: _('AdGuard VPN'),

	hopModes: {
		standard: { label: _('Standard') }
	},

	features: {
		free: { label: _('Free'), badge: _('free') }
	},

	dns: {
		adguard: _('AdGuard DNS, blocking ads and trackers'),
		adguard_unfiltered: _('AdGuard DNS, without filtering')
	},

	signOutNote: _('Signing out stops this account\'s tunnels and forgets its tokens. Networks routed through them stay blocked until you sign in again or disable the instance.'),

	// ── sign-in ──────────────────────────────────────────────────────────
	//
	// Steps: '' (nothing yet: Sign in with AdGuard asks for a code),
	// 'resume' (the dialog opened by Show code: the router is asked for the
	// code it holds) and 'confirm' (the code is shown and asked about).
	//
	// Each drawing of a step is a run (begin): its code, interval, expiry,
	// timers and elements, and whether the code is over (it expired, was
	// refused or cancelled: the next press asks for a new one) live on the
	// run and nowhere else. A code that ran out here still owes the router
	// one last question (`lastAsk`): it was perhaps confirmed at the last
	// moment, and the router's answer ends the sign-in there.
	//
	// Every timer and every answer holds the run it was started from and
	// touches that run only while it is the current one, drawn in the dialog
	// on screen (current): an answer for an older run changes no state,
	// asks nothing, arms nothing and draws nothing. What it answers is still
	// handed to the page, which decides whether the sign-in it belongs to is
	// still the one in progress (Cancel sign-in abandons it).

	// A new run for the step being drawn; the one before stops.
	begin: function (api) {
		if (this.run)
			this.stopTimers(this.run);
		this.run = { api: api, over: false, lastAsk: false, resumeAsked: false,
			code: null, interval: 0, expiresAt: 0, deadline: null,
			pollTimer: null, tickTimer: null, resumeTimer: null };
		return this.run;
	},

	// Whether `run` is the one drawn in the dialog on screen.
	current: function (run) {
		return !!run && this.run === run && run.api.open();
	},

	loginLabels: function (api) {
		var run = this.run;
		if (api.step === 'confirm' && run && (!run.over || run.lastAsk))
			return { submit: _('Check now'), close: _('Close') };
		return { submit: (api.step === '' ? _('Sign in with AdGuard') : _('Get a new code')) };
	},

	renderLogin: function (api) {
		var self = this;
		var nodes = api.nodes;
		var run = this.begin(api);
		if (api.step === 'confirm' && codeData(api.data))
			return this.renderCode(run, api.data);
		if (api.step === 'resume') {
			// Show code opened the dialog: the router is asked for the code
			// as soon as the dialog is drawn, or, while a question of the
			// dialog closed before is still on the wire (the page asks one
			// thing at a time), as soon as that one is answered; but not
			// past the expiry of the code this page last showed, when it
			// knows one: that code is over.
			var d = codeData(api.data);
			run.deadline = d ? d.expires_at : null;
			run.textEl = E('p', {}, nodes(_('Asking the router for the code of the sign-in in progress…')));
			var ask = function () {
				if (!self.current(run) || run.resumeAsked || run.over)
					return;
				if (run.deadline != null && Date.now() / 1000 >= run.deadline) {
					run.over = true;
					dom.content(run.textEl, nodes(_('The code has expired.')));
					return;
				}
				api.submit();
				run.resumeTimer = setTimeout(ask, 1000);
			};
			run.resumeTimer = setTimeout(ask, 0);
			return run.textEl;
		}
		// Nothing to show (a step with no code in it): the next press asks
		// for a code.
		run.over = (api.step !== '');
		return E('div', {}, nodes([
			E('p', {}, nodes(_('AdGuard VPN signs this router in with a code: the next step shows it, with a link to the AdGuard sign-in page, where you confirm it with your AdGuard account.'))),
			E('div', { class: 'cbi-value-description' },
				nodes(_('Your AdGuard password is entered on AdGuard\'s page only; it never reaches this router.')))
		]));
	},

	// The code, the link, the time left, and the poll.
	renderCode: function (run, d) {
		var self = this;
		var nodes = run.api.nodes;
		var page = signInPage(d);
		run.code = d.user_code;
		run.interval = d.interval;
		run.expiresAt = d.expires_at;
		run.codeEl = E('strong', { class: 'bw-adguard-code', style: 'font-size:1.6em;letter-spacing:.08em;user-select:all' },
			nodes(d.user_code));
		run.leftEl = E('span', { class: 'bw-adguard-left' });
		run.waitEl = E('p', { class: 'bw-adguard-wait' }, nodes(_('Waiting for confirmation…')));
		run.cancelEl = E('button', { type: 'button', class: 'cbi-button cbi-button-remove bw-adguard-cancel',
			click: function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return self.cancelSignIn(run);
			} }, nodes(_('Cancel sign-in')));
		var out = E('div', { class: 'bw-adguard-signin' }, nodes([
			E('p', {}, nodes(_('Confirm this code on the AdGuard sign-in page:'))),
			E('p', {}, nodes(run.codeEl)),
			E('p', {}, nodes(page
				? E('a', { href: page, target: '_blank', rel: 'noopener noreferrer' }, nodes(_('Open the AdGuard sign-in page')))
				: _('Open the AdGuard sign-in page from the AdGuard VPN app or website and enter the code there.'))),
			E('p', { class: 'cbi-value-description' }, nodes(run.leftEl)),
			run.waitEl,
			E('div', { class: 'cbi-value-description' },
				nodes(_('You can close this window: the router finishes the sign-in by itself once the code is confirmed. Show code on the account brings the code back.'))),
			E('p', {}, nodes(run.cancelEl))
		]));
		this.tick(run);
		this.schedulePoll(run);
		return out;
	},

	// The time left, once a second while the run is current. When it runs
	// out the code is over here: nothing more is asked on a timer, however
	// a question still on the wire ends, and the router is asked once more
	// (now, or at the next press if a question is still on the wire), which
	// ends the sign-in there and says so in the dialog.
	tick: function (run) {
		var self = this;
		clearTimeout(run.tickTimer);
		if (!this.current(run) || run.over)
			return;
		var left = secondsLeft(run);
		dom.content(run.leftEl, run.api.nodes(left > 0 ? _('The code expires in %s.').format(clock(left))
			: _('The code has expired.')));
		if (left <= 0) {
			run.over = true;
			run.lastAsk = true;
			clearTimeout(run.pollTimer);
			run.api.submit();
			return;
		}
		run.tickTimer = setTimeout(function () { self.tick(run); }, 1000);
	},

	// The router is asked every `interval` seconds (the interval it
	// answered last) while the run is current and its code can still be
	// confirmed, and never at or past the code's expiry: the last question
	// is the countdown's. A question the page does not send (one still on
	// the wire, a pause after a failure) is simply asked at the next
	// interval.
	schedulePoll: function (run) {
		var self = this;
		if (!this.current(run))
			return;
		clearTimeout(run.pollTimer);
		if (run.over || secondsLeft(run) <= 0)
			return;
		run.pollTimer = setTimeout(function () {
			if (!self.current(run) || run.over || secondsLeft(run) <= 0)
				return;
			// The next one is timed from this one's answer, with the
			// interval that answer gave.
			Promise.resolve(run.api.submit()).then(function () { self.schedulePoll(run); });
		}, run.interval * 1000);
	},

	stopTimers: function (run) {
		clearTimeout(run.pollTimer);
		clearTimeout(run.tickTimer);
		clearTimeout(run.resumeTimer);
	},

	// The code can no longer be confirmed: the timers stop and the dialog
	// says why; the button then asks for a new code.
	endCode: function (run, why) {
		run.over = true;
		run.lastAsk = false;
		this.stopTimers(run);
		if (run.waitEl)
			dom.content(run.waitEl, run.api.nodes(why));
		if (run.cancelEl)
			run.cancelEl.disabled = true;
	},

	submitLogin: function (api) {
		var self = this;
		// The run drawn in the dialog this press is from (renderLogin
		// always runs first).
		var run = this.run;
		if (api.step === 'confirm' && (!run.over || run.lastAsk)) {
			run.lastAsk = false;
			return this.poll(run, api);
		}
		if (api.step === 'resume' && !run.over) {
			run.resumeAsked = true;
			return api.login({ step: 'resume' }).then(function (res) {
				if (res.next && res.next.step === 'confirm' && codeData(res.next.data))
					return { next: res.next };
				// A refusal: the dialog says it, and waits for Get a new
				// code.
				if (self.current(run))
					run.over = true;
				return refusal(res);
			});
		}
		return api.login({ step: 'start' }).then(function (res) {
			if (res.next && res.next.step === 'confirm' && codeData(res.next.data))
				return { next: res.next };
			return refusal(res);
		});
	},

	// One question to the router: signed in, still waiting (the same code:
	// nothing to redraw), a new code to show, or the end of this code. A
	// router that does not answer is a failure of this question only: the
	// next one is asked at the next interval.
	poll: function (run, api) {
		var self = this;
		return api.login({ step: 'poll' }).then(function (res) {
			var here = self.current(run);
			if (res.ok === true) {
				if (here)
					self.stopTimers(run);
				return { ok: true };
			}
			var d = (res.next && res.next.step === 'confirm') ? codeData(res.next.data) : null;
			if (d && d.user_code === run.code) {
				if (here) {
					run.interval = d.interval;
					run.expiresAt = d.expires_at;
					// The next question on the timer is timed from this
					// answer, whoever asked (the timer, or Check now).
					self.schedulePoll(run);
				}
				return { wait: true };
			}
			if (d)
				return { next: res.next };
			if (here)
				self.endCode(run, _('This code can no longer be confirmed.'));
			return refusal(res);
		});
	},

	// Cancel sign-in: the router drops the sign-in in progress (its answer
	// to that is "not signed in"); whatever the page still awaits for it is
	// abandoned, and the dialog closes. Until the router answers, the
	// dialog's button is held out of reach: no new sign-in can start in
	// this dialog under the cancel, so its answer only ever speaks for the
	// sign-in it was sent for.
	cancelSignIn: function (run) {
		var self = this;
		var api = run.api;
		this.endCode(run, _('Cancelling the sign-in…'));
		var asked = api.login({ step: 'cancel' });
		return (typeof api.hold === 'function' ? api.hold(asked) : asked).then(function (res) {
			if (res.ok === true || res.code === 'not_logged_in') {
				api.abandon();
				api.close();
				return;
			}
			if (self.current(run))
				dom.content(run.waitEl, api.nodes(_('The sign-in could not be cancelled: %s').format(res.error || _('no response'))));
		}, function (e) {
			if (self.current(run))
				dom.content(run.waitEl, api.nodes(_('The sign-in could not be cancelled: %s').format((e && e.message) || e)));
		});
	},

	// A sign-in still in progress (a code not yet confirmed), with or
	// without a session beside it: Show code opens the dialog with that
	// code, and Cancel sign-in drops it at the router (a session there
	// stays). Both handlers run on the page. The cancel drops at once what
	// the page still awaits for that sign-in, so a late answer to it draws
	// nothing; pressed again before the router answers, it sends nothing
	// more.
	statusAction: function (action, api) {
		if (action !== 'device_pending')
			return null;
		var self = this;
		var out = {
			label: _('Show code'),
			detail: _('sign-in in progress'),
			alongside: _('a new sign-in is waiting for its code'),
			explain: _('A sign-in is waiting for its code to be confirmed on the AdGuard sign-in page. The router finishes it by itself once the code is confirmed; Show code shows the code again.'),
			handler: function () {
				return this.showLoginModal(api.account.id, 'resume');
			}
		};
		if (typeof api.login === 'function' && typeof api.reloadSession === 'function')
			out.cancel = {
				label: _('Cancel sign-in'),
				handler: function (ev) {
					var page = this;
					var aid = api.account.id;
					var failed = function (why) {
						page.notice(_('The sign-in could not be cancelled: %s').format(why), 'error');
					};
					if (ev && ev.preventDefault)
						ev.preventDefault();
					self.rowCancels = self.rowCancels || {};
					if (self.rowCancels[aid])
						return self.rowCancels[aid];
					if (typeof api.abandon === 'function')
						api.abandon();
					var p = api.login({ step: 'cancel' }).then(function (res) {
						if (res.ok !== true && res.code !== 'not_logged_in')
							failed(res.error || _('no response'));
					}, function (e) {
						failed((e && e.message) || e);
					}).then(function () {
						delete self.rowCancels[aid];
						return api.reloadSession();
					});
					self.rowCancels[aid] = p;
					return p;
				}
			};
		return out;
	},

	// ── the account line ─────────────────────────────────────────────────

	// The plan, the license's expiry, a license over its device limit (the
	// service may then refuse new devices; the router stays signed in) and
	// the devices it allows. The service counts no devices in use for the
	// router, so none is claimed.
	renderAccount: function (info) {
		if (!info)
			return null;
		var parts = [];
		if (info.plan === 'premium')
			parts.push(_('Premium'));
		else if (info.plan === 'free')
			parts.push(_('Free plan'));
		if (typeof info.expires_at === 'number' && info.expires_at > 0)
			parts.push(_('license until %s').format(fmtDate(info.expires_at)));
		if (info.license_status === 'LIMIT_EXCEEDED')
			parts.push(_('device limit reached, so AdGuard may refuse new devices'));
		if (typeof info.max_devices === 'number' && info.max_devices > 0)
			parts.push(N_(info.max_devices, 'up to %d device', 'up to %d devices').format(info.max_devices));
		return parts.length ? parts.join(', ') : null;
	},

	// ── settings of an instance: the protocol, the key exchange and the
	//    TLS fingerprint ──────────────────────────────────────────────────

	renderInstanceSettings: function (api) {
		var self = this;
		this.instApi = api;
		var nodes = api.nodes;
		this.protoSel = E('select', { class: 'cbi-input-select', id: 'bw-adguard-protocol',
			'data-bw-focus': 'adguard-protocol' }, nodes([
			E('option', { value: 'http2' }, nodes(_('HTTP/2'))),
			E('option', { value: 'http3' }, nodes(_('HTTP/3 (QUIC)')))
		]));
		this.pqBox = E('input', { type: 'checkbox', id: 'bw-adguard-pq', 'data-bw-focus': 'adguard-pq' });
		this.tlsSel = E('select', { class: 'cbi-input-select', id: 'bw-adguard-tls',
			'data-bw-focus': 'adguard-tls' }, nodes([
			E('option', { value: 'chrome' }, nodes(_('Chrome'))),
			E('option', { value: 'firefox' }, nodes(_('Firefox'))),
			E('option', { value: 'safari' }, nodes(_('Safari'))),
			E('option', { value: 'okhttp' }, nodes(_('OkHttp (Android apps)')))
		]));
		this.protoSel.addEventListener('change', function () { api.markDirty('protocol'); });
		this.pqBox.addEventListener('change', function () { api.markDirty('post_quantum'); });
		this.tlsSel.addEventListener('change', function () { api.markDirty('tls_profile'); });
		this.loadSettings();
		return {
			node: E('div', {}, nodes([
				api.row(_('Protocol'), [ this.protoSel ],
					_('How the tunnel reaches the server. HTTP/2 by default; HTTP/3 can be faster on a lossy line, but some networks block it.'),
					'bw-adguard-protocol'),
				api.row(_('Post-quantum key exchange'), [ this.pqBox ],
					_('On by default: the connection\'s keys are agreed in a way a future quantum computer cannot break. Turn it off only if the tunnel does not connect with it.'),
					'bw-adguard-pq'),
				api.row(_('TLS fingerprint'), [ this.tlsSel ],
					_('Which client the start of the tunnel\'s encrypted connection looks like to the network. Chrome by default; try another one if a network slows down or drops the default. The server\'s name stays visible to the network either way.'),
					'bw-adguard-tls')
			])),
			validate: function () { return null; },
			// The defaults are the absence of the option.
			collect: function () {
				api.set('protocol', self.protoSel.value === 'http3' ? 'http3' : '');
				api.set('post_quantum', self.pqBox.checked ? '' : '0');
				api.set('tls_profile', self.tlsSel.value === 'chrome' ? '' : self.tlsSel.value);
			}
		};
	},

	// The instance's values as the router reads them: HTTP/3 only when it
	// says so, post-quantum off only when it says off, a fingerprint other
	// than Chrome only when it names one the router takes.
	loadSettings: function () {
		var proto = this.instApi.get('protocol');
		var pq = this.instApi.get('post_quantum');
		var tls = this.instApi.get('tls_profile');
		this.protoSel.value = (proto === 'http3') ? 'http3' : 'http2';
		this.pqBox.checked = !(typeof pq === 'string' && OFF_WORDS.indexOf(pq) >= 0);
		this.tlsSel.value = (TLS_PROFILES.indexOf(tls) >= 0) ? tls : 'chrome';
	}
});
