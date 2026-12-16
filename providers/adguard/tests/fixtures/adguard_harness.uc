// SPDX-License-Identifier: MIT
// The provider's own tests run it the way the contract suite does: a fresh
// context per call over one backing (burrow/tests/contract/ctx.uc), and the
// scripted API of adguard_world.uc. On top of that:
//
//   * every write of the secret store is counted, and the next ones can be
//     made to fail (fail_sets), as a full tmpfs or a broken store would;
//   * the calling process can be switched (as(pid)), ended (die(pid)) and
//     the router rebooted (reboot()), which is what a reservation's owner
//     check reads;
//   * the API can be interrupted in the middle of a request (world.hook):
//     what another process does while a request is in flight is run there.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/adguard_world.uc')();
const MODULE = HERE + '/../../files/usr/share/ucode/burrow/provider/adguard.uc';

const OPTIONS = { protocol: 'http2', post_quantum: true, tls_profile: 'chrome', app_version: '2.12.0.3' };

function make(opts) {
	opts = opts || {};
	let h = { sets: 0, deletes: 0, fail_sets: 0, fail_deletes: 0 };
	h.P = loadfile(MODULE)();
	h.b = CTXD.make({
		provider: 'adguard',
		settings: function(inst) { return { name: inst, hop_mode: 'standard', locations: [ 'de' ] }; },
		options: opts.options || OPTIONS,
		respond: function(req) { return h.w.respond(req); }
	});
	h.j = h.b.journal;
	h.w = W.make({ now: function() { return h.j.now; } }, opts.world);

	let wrap = function(ctx) {
		let set0 = ctx.secrets.set, del0 = ctx.secrets.delete;
		ctx.secrets.set = function(k, v) {
			h.sets++;
			if (h.fail_sets > 0) {
				h.fail_sets--;
				return false;
			}
			return set0(k, v);
		};
		ctx.secrets.delete = function(k) {
			h.deletes++;
			if (h.fail_deletes > 0) {
				h.fail_deletes--;
				return false;
			}
			return del0(k);
		};
		return ctx;
	};
	h.A = function() { return wrap(h.b.account()); };
	h.I = function(name) { return wrap(h.b.instance(name || 'main')); };

	// The stored account object, as it is now (a copy).
	h.acct = function() { return CTXD.clone(h.j.secrets.acct); };
	h.put = function(a) { h.j.secrets.acct = CTXD.clone(a); };
	h.now = function() { return h.j.now; };
	h.advance = function(s) { h.b.advance(s); };

	// The process that makes the next calls; a pid not seen before starts now.
	h.as = function(pid) {
		if (h.j.live['' + pid] == null)
			h.j.live['' + pid] = 1000 + pid;
		h.j.owner = { boot_id: h.j.boot_id, pid: pid, starttime: h.j.live['' + pid] };
	};
	h.die = function(pid) { delete h.j.live['' + pid]; };
	h.reboot = function() {
		h.j.boot_id = 'b0a1f9c2-0000-4000-8000-0000000000' + sprintf('%02d', ++h.boots);
		h.j.live = {};
		h.as(4100);
	};
	h.boots = 1;
	h.requests = function(kind) { return h.w.count(kind); };

	// One full sign-in through the provider: start, then polls at the pace
	// the code asks for, until it answers.
	h.signin = function() {
		let r = h.P.login(h.A(), { step: 'start' });
		for (let i = 0; i < 8 && r && !r.ok && r.next; i++) {
			h.advance(r.next.data.interval);
			r = h.P.login(h.A(), { step: 'poll' });
		}
		return r;
	};
	return h;
}

return { make, W, CTXD, OPTIONS, MODULE };
