// SPDX-License-Identifier: MIT
// One-shot rotation worker. Builds the candidate set once, tries servers
// without replacement, verifies each with a WireGuard handshake, and
// restores the previously working peer if every candidate fails. Overlapping
// runs are prevented with a lock. Rotation is cheap: the key belongs to the
// instance, not to a server, so only the peer — built offline by the
// provider's peer() — changes per server.

'use strict';

import { rand, srand } from 'math';
import { readfile } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');

// Seconds given to any `ubus` call. ubus bounds itself with -t, which is the
// only bound available here: stock OpenWrt has no `timeout` binary, no busybox
// timeout applet, and this package declares no coreutils-timeout — a previous
// attempt wrapped the probe in `timeout` and was inert on the router while the
// suite, running on a machine that has GNU timeout, stayed green.
//
// Every call, not just the readiness probe: a wedged ubusd otherwise hangs an
// apply, the rpcd request behind it and the page in front of that, with no
// bound anywhere on the path.
const UBUS_TIMEOUT_S = '5';
const load_settings = _common.load_settings,
      cache_file_path = _common.cache_file_path,
      iso_ts = _common.iso_ts,
      atomic_write = _common.atomic_write,
      acquire_lock = _common.acquire_lock,
      release_lock = _common.release_lock,
      log = _common.log,
      run = _common.run,
      require_ipv6_active = _common.require_ipv6_active,
      validate_instance = _common.validate_instance;
const cache_head = require('burrow.cache').cache_head;
const _routing = require('burrow.routing');
const _tunnel = require('burrow.tunnel');
const _transport = require('burrow.transport');
const reconcile_ipv6 = _routing.reconcile_ipv6;
const _underlay = require('burrow.underlay');
const _select = require('burrow.select');
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const sample = _select.sample;
const _apply = require('burrow.apply');
const bring_up = _apply.bring_up,
      current_peer = _apply.current_peer,
      restore_peer = _apply.restore_peer,
      tear_down_peer = _apply.tear_down_peer,
      saved_ipv6_capable = _apply.saved_ipv6_capable,
      drop_noncompliant_peer = _apply.drop_noncompliant_peer,
      mark_ipv6_unmet = _apply.mark_ipv6_unmet,
      teardown_note = _apply.teardown_note,
      connect_one = _apply.connect_one,
      verify_handshake = _apply.verify_handshake,
      restore_wan_default = _apply.restore_wan_default,
      wan_default_snapshot = _apply.wan_default_snapshot;

// Per-instance state/lock paths, named after the instance; null without a
// valid name. All under RUN_DIR (tmpfs): nothing here outlives a reboot.
// The state is in the private directory (burrow.common PRIVATE_DIR), read
// only as this process's user's own file (read_own); while that directory
// cannot be used there is no state, and none is written.
function state_path(instance) {
	let n = validate_instance(instance);
	return n ? _common.PRIVATE_DIR + '/burrow_rotate_state_' + n + '.json' : null;
}

// How long one rotation may take, rollback and WAN recovery included: it
// holds the instance's lock throughout, and an apply, a renewal or a teardown
// of the instance waits for it. Two deadlines (burrow.common with_deadline):
// the whole rotation runs against ROTATE_MAX_RUNTIME, and the candidates
// against that less ROLLBACK_RESERVE, kept back for putting the previous peer
// back and healing the WAN. Every command on the way that can block runs
// against the deadline in force and is killed there (common.bounded), a
// handshake wait gets only the time that is left, and no candidate starts
// once its deadline has passed. Both deadlines count from the same start —
// the moment the rotation has its locks — so the work before the first
// candidate comes out of the candidates' time, never out of the reserve.
// What the bound does not cover (local netlink reads, a killed command's
// children): see burrow.common, "Commands under a deadline".
const ROTATE_MAX_RUNTIME = _common.APPLY_MAX_RUNTIME;
const ROLLBACK_RESERVE = 60;

function lock_path(instance) {
	let n = validate_instance(instance);
	return n ? _common.RUN_DIR + '/burrow_rotate_' + n + '.lock' : null;
}

function state_lock_path(instance) {
	let n = validate_instance(instance);
	return n ? _common.RUN_DIR + '/burrow_rotate_state_' + n + '.lock' : null;
}

// Fisher-Yates shuffle in a copy. Exported for testing.
function shuffle(list) {
	let a = [];
	for (let x in list)
		push(a, x);
	for (let i = length(a) - 1; i > 0; i--) {
		let j = rand() % (i + 1);
		let t = a[i]; a[i] = a[j]; a[j] = t;
	}
	return a;
}

// Exclusion key of the current peer: gateway || the server's address || null.
// The stamped burrow_gateway is the intended key; fall back to
// the address (burrow.apply current_peer: never a relay's on this router) so a peer written without the stamp (hand-made, or a
// restored null-gateway snapshot) still cannot be re-selected and reported
// as a rotation. Pure/testable.
function current_key(saved) {
	return saved ? (saved.gateway || (exists(saved, 'server') ? saved.server : saved.endpoint_host) || null) : null;
}

// Selection minus the current gateway, in random order, at most `limit` of
// them (select.PLAN_MAX without one). Drawn from the instance's location set
// (or the legacy country/city selection) in one walk that keeps no more than
// that (burrow.select sample). The stamp holds the server id, but an older
// stamp or a hand-made peer may carry one of its aliases: the exclusion
// covers both, or rotation could pick the server it is already on and report
// a change. Pure/testable.
function plan_candidates(cache, settings, current_gateway, limit) {
	return sample(cache, settings, limit, current_gateway).list;
}

// Persisted { last_attempt, last_success, server, updated_at } or null.
function read_state(instance) {
	let path = state_path(instance);
	let f = path ? _common.read_own(path) : null;
	if (!f)
		return null;
	try {
		return json(f);
	} catch (e) {
		return null;
	}
}

// Merge fields into the persisted state under the state lock; stamps
// updated_at, atomic write. The atomic rename protects readers from partial
// JSON; the lock protects the read-modify-write cycle from concurrent daemon
// and worker updates. Returns the merged state or null.
function record(fields, instance) {
	let name = validate_instance(instance);
	if (!name)
		return null;
	let lock = null;
	// A state update normally holds the lock for only a few milliseconds.
	// Wait through a stale lock's 30-second reclamation window instead of
	// silently dropping rotation or watchdog metadata.
	// No lock can be had at all (burrow.common lock_refused): nothing to
	// wait for, and the reason is said once by the private directory's
	// own line.
	for (let i = 0; i < 1550 && !lock; i++) {
		lock = acquire_lock(state_lock_path(instance), 30);
		if (!lock && (_common.stop_requested() || _common.lock_refused() != null))
			break;
		if (!lock)
			sleep(20);
	}
	if (!lock) {
		if (_common.lock_refused() == null)
			log('could not lock rotation state for ' + name);
		return null;
	}

	let st = null;
	let ok = _common.holding(lock, function() {
		st = read_state(instance) || {};
		for (let k in fields)
			st[k] = fields[k];
		st.updated_at = iso_ts();
		return atomic_write(state_path(instance), sprintf('%J', st));
	});
	if (!ok) {
		log('could not write rotation state for ' + name);
		return null;
	}
	return st;
}

// Persisted last_attempt epoch or 0. The daemon schedules from this
// persisted value instead of an in-memory counter, so a restart — e.g.
// after every config save — does not reset the rotation clock and fire
// again.
function last_attempt_ts(instance) {
	let st = read_state(instance);
	return (st && type(st.last_attempt) == 'int') ? st.last_attempt : 0;
}

// Record a rotation attempt timestamp (called by the daemon before forking
// so overlapping ticks cannot double-fire).
function mark_attempt(ts, instance) {
	record({ last_attempt: ts }, instance);
}

// The peer's final IPv6 stamp and the current network devices both feed the
// DNS payload. Commit and activate it after a peer change; false makes the
// caller-visible rotation fail and leaves the desired state for a later retry.
function settle_steer_dns(uci, s) {
	let dns = _routing.refresh_steer_dns(uci, s);
	for (let note in dns.notes)
		log('routing: ' + note);
	if (dns.failed)
		return false;
	if (!dns.changed_firewall)
		return true;
	let record = _routing.owe_committing([ 'firewall' ], () => uci.commit('firewall'));
	if (record.tokens == null || record.done !== true) {
		log('could not record and commit the steered DNS firewall reload');
		return false;
	}
	return _routing.activate_firewall();
}

function rotate_inner(uci, instance) {
	let res = _instance.resolve(uci, instance);
	let s = res.s;
	if (_common.exit_pinned(s))
		return { skipped: true, reason: 'fixed server configured' };
	if (!res.ok)
		return { skipped: true, reason: res.error, runnable: false };

	let iface = s.interface;

	// Fail fast instead of burning max_retries × verify_timeout on servers that
	// cannot possibly hand shake: without a key there is no tunnel to move, and
	// an expired registration makes every candidate reject us. The UI turns
	// these into 'login' / 'renew_key' instead of a vague failure.
	if (!_tunnel.configured(uci, iface))
		return { skipped: true, reason: 'instance has no keypair yet; apply first' };
	let rec = _registration.read(s.name);
	if (_registration.expired(rec, time()))
		return { error: 'the key registration expired; renew it before rotating',
			registration_expired: true };

	// The list is walked once for the plan, never held whole
	// (burrow.cachefile, burrow.select sample).
	let cache = { path: cache_file_path(s) };
	if (!cache_head(cache.path))
		return { error: 'server list not available; refresh the cache first' };

	// A pinned entry server stays through rotations, which go on (unlike a
	// pinned exit); one that cannot be used stops the rotation as it stops
	// an apply, before anything is written.
	let entry_refused = _apply.entry_pin_refusal(uci, cache, s);
	if (entry_refused)
		return { error: entry_refused.error };

	srand(time());
	let saved = current_peer(uci, iface);
	let current_gw = current_key(saved);
	// The pinned entry is no candidate, nor is the current exit while the
	// live peer enters as configured: both left out before the draw, so
	// neither takes one of the attempts. A live peer that does not (the
	// configured entry was never applied, or it is one-hop) is no reason to
	// leave its exit: the same exit through the configured entry is a change,
	// and may be the only one there is.
	let entry_pin = _apply.pinned_entry(cache, s);
	let pin_id = (entry_pin && entry_pin.relay) ? entry_pin.relay.id : null;
	let applied = !saved || _apply.saved_fits_entry(saved, s, pin_id);
	let sel = sample(cache, s, s.max_retries, applied ? [ current_gw, pin_id ] : [ pin_id ]);
	if (!sel.ok)
		return { error: (sel.error == 'busy') ? 'the server list is being read by other work; try again shortly'
			: 'server list not available; refresh the cache first' };

	// Checked on what the selection allows before the current gateway is
	// left out, so the reason survives: an empty plan alone is
	// indistinguishable from "nothing else to move to", and rotation would
	// report a routine no-op while the instance is in fact pinned to a
	// configuration that can never satisfy the IPv6 requirement. The watchdog
	// rotates through here too, so this is also what stops it recovering onto
	// a gateway without IPv6.
	if (sel.eligible == 0 && sel.ipv6_filtered && sel.matched > 0) {
		// And if the tunnel is currently on a gateway without the bit, it goes
		// too: reporting the requirement as failed while continuing to carry
		// the user on a gateway that violates it is the worst of both worlds.
		// A compliant tunnel is left alone — see apply.drop_noncompliant_peer.
		let down = drop_noncompliant_peer(uci, s);
		mark_ipv6_unmet(uci, s, 'no_gateway');
		if (down && reconcile_ipv6(uci, s)) {
			uci.commit('network');
			_common.bounded([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'network', 'reload' ], run);
		}
		settle_steer_dns(uci, s);
		return { error: 'no IPv6 gateways in the selected locations' +
				(down ? teardown_note(s) : ''),
			ipv6_required: true, tunnel_down: down || null };
	}

	// Asked before a single candidate is written. With no uplink to carry the
	// current endpoint there is none for the next one either, and walking the
	// plan would rewrite the peer once per server, roll it back, and report a
	// failure the watchdog then backs off from — for an outage that has
	// nothing to do with any server. The watchdog recovers through here, so
	// this is also what keeps a WAN outage from burning its retries.
	if (saved) {
		let gate = _underlay.prepare(uci, s, true);
		if (!gate.go)
			// A leak hold refuses a manual rotation the same way it refuses
			// the schedule and the watchdog; only the wording differs.
			return { skipped: true, reason: gate.hold ? 'held after a leak' : _apply.wait_label(gate.reason),
				waiting_for_uplink: true, held: gate.hold || null, detail: gate.reason };
	}

	let plan = sel.list;
	if (length(plan) == 0)
		// Only the current server matches the selection — nothing to rotate to.
		// Keep the working tunnel; this is a no-op, not a failure.
		return { skipped: true, reason: 'no other server for the current selection' };

	let env = { res: res, cache: cache, reg: rec ? rec.registration : null, uci: uci, peer: null };
	let parked = null;
	// The deadline for trying candidates: the rotation's own end, set when
	// it took its locks, less the rollback's reserve.
	let end = _common.deadline_at();
	let deadline = ((end != null) ? end : _common.clock.now() + ROTATE_MAX_RUNTIME) - ROLLBACK_RESERVE;
	let tried = 0, untried = 0;
	for (let relay in plan) {
		// Never rotate onto the current server: a successful rotation must change
		// the gateway. plan_candidates already drops it; this guards the case
		// where the exclusion key was unknown (unstamped peer).
		if (applied && current_gw && _select.names(relay, current_gw))
			continue;
		if (_common.clock.now() >= deadline) {
			untried++;
			continue;
		}
		tried++;
		// The candidate's commands run against its deadline: an ifup or a
		// reload that blocks is killed there and counts as this candidate
		// failing, so it cannot eat into the rollback's time.
		let shaken = _common.with_deadline(deadline, function() {
			if (!connect_one(uci, iface, relay, env))
				return null;
			// No longer than the deadline leaves, and at least one look.
			let left = deadline - _common.clock.now();
			return verify_handshake(iface, (left < s.verify_timeout) ? ((left > 1) ? left : 1) : s.verify_timeout);
		});
		if (shaken == null) {
			// Parked on this candidate's endpoint (the check above passed for
			// the current one, so only an endpoint-specific route can do
			// this). Stop: the rollback below puts the working peer back, and
			// its bring_up goes through the same gate.
			parked = _apply.parked();
			if (parked)
				break;
			continue;
		}
		// Verified by its WireGuard handshake (above), not by a ping routed
		// through it: a routed ping can fail on a perfectly good server, which
		// made rotation cycle servers.
		if (shaken) {
			let id = relay.id;
			// Whether IPv6 may go through the tunnel is a property of the
			// server, and rotation has just changed it. Nothing else re-runs
			// the routing enforcement on this path, so the v6 rules would keep
			// describing the gateway we left: a lookup rule pointing at a
			// server that drops IPv6 black-holes every steered client, and the
			// other way round IPv6 stays blocked on a server that forwards it.
			if (reconcile_ipv6(uci, s)) {
				uci.commit('network');
				// Plain netifd rules; a reload applies the delta and leaves
				// the freshly connected interface alone.
				_common.bounded([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'network', 'reload' ], run);
			}
			record({ last_success: time(), server: id }, instance);
			log('rotated ' + s.name + ' to ' + id);
			if (!settle_steer_dns(uci, s))
				return { ok: false, server: id, error: 'rotated to ' + id +
					', but the firewall could not prepare or activate its DNS rules; the update stays retryable' };
			return { ok: true, server: id };
		}
	}

	// Every different candidate failed to handshake — keep a working tunnel by
	// rolling back to the last working peer. Unless the requirement is on and
	// that peer is one it excludes: the candidates were filtered, but the peer
	// being rolled back to predates the requirement, and restoring it would
	// put the instance straight back on the gateway the refusal is about.
	if (saved && require_ipv6_active(s) && !saved_ipv6_capable(saved)) {
		tear_down_peer(uci, iface);
		// As in apply: the candidates were filtered, so these gateways do
		// forward IPv6 and were only unreachable.
		mark_ipv6_unmet(uci, s, 'unreachable');
		log(s.name + ': took the tunnel down rather than roll back to a ' +
			'gateway that does not forward IPv6');
		if (reconcile_ipv6(uci, s)) {
			uci.commit('network');
			_common.bounded([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'network', 'reload' ], run);
		}
		settle_steer_dns(uci, s);
		return { error: 'could not reach an IPv6 gateway for the current selection' +
				teardown_note(s),
			ipv6_required: true, tunnel_down: true, restored: false };
	}
	// A saved peer that is not what the settings ask for is not put back (see
	// apply.saved_unfit): the last candidate stays for the next attempt.
	let unfit = _apply.saved_unfit(saved, s, pin_id);
	if (unfit) {
		settle_steer_dns(uci, s);
		return env.written ? { error: 'no working server found; the previous connection ' + unfit +
				', so it was not restored', restored: false }
			: { error: 'no working server found; nothing was changed, the previous connection was left as it was',
				restored: false };
	}
	// The rollback runs against what is left of the whole budget (the
	// reserve): an ifup that blocks is killed at the end of it, and said so.
	let back_up = null;
	if (saved) {
		restore_peer(uci, iface, saved);
		uci.commit('network');
		back_up = bring_up(iface, uci);
	}
	settle_steer_dns(uci, s);
	if (parked)
		return { skipped: true, reason: _apply.wait_label(parked), waiting_for_uplink: true,
			detail: parked, restored: saved != null };
	if (untried)
		return { error: sprintf('no working server among the %d candidates the rotation\'s time budget ' +
			'(%d s) allows; %d more were not tried', tried, ROTATE_MAX_RUNTIME, untried),
			budget_spent: true, tried: tried, untried: untried, restored: saved != null, restored_up: back_up };
	return { error: 'no working server found', restored: saved != null, restored_up: back_up };
}

// Public rotation entry: per-instance lock, skip on pinned fixed_server or
// empty plan, try candidates with handshake verify (never the current
// gateway), restore the saved peer on total failure.
function rotate(uci, instance, wait_ms) {
	uci = uci || cursor();
	let name = validate_instance(instance);
	if (!name)
		return { error: 'a valid instance name is required; there is no default instance', code: 'invalid_input' };
	let lock = _common.acquire_owned_lock(lock_path(name));
	if (!lock)
		return { skipped: true, reason: 'rotation already running' };

	let res;
	try {
		// And then the instance lock (rotation, then instance: the one
		// order): no apply, renewal or teardown of the instance runs in the
		// middle of a rotation, and the rotation starts from the settings as
		// they are once it has the lock — an instance deleted meanwhile is
		// left alone. Busy is answered at once: nothing was done, so there is
		// nothing to heal either.
		res = _registration.with_instance(name, function() {
			_apply.reread(uci);
			if (uci.get('burrow', name) == null)
				return { skipped: true, reason: 'no such instance' };
			// The whole rotation, rollback and heal included, by this —
			// counted from now, before anything else is done.
			let start = _common.clock.now();
			// Before anything here reloads netifd: what the heal puts back.
			let snap = wan_default_snapshot();
			return _common.with_deadline(start + ROTATE_MAX_RUNTIME, function() {
				// A process tunnel: its own order (burrow.process rotate).
				if (_tunnel.is_process(uci, name))
					return require('burrow.process').rotate(uci, name);
				if (!_apply.hold_on_disk(uci, load_settings(uci, name)))
					return { error: _apply.HOLD_FAILED };
				let r = rotate_inner(uci, instance);
				restore_wan_default(snap);
				return r;
			});
		}, (wait_ms != null) ? wait_ms : _registration.io.catch_up_wait_ms);
		if (type(res) == 'object' && res.ok === false && type(res.error) == 'object')
			res = { skipped: true, reason: res.error.message, busy: true };
	} catch (e) {
		res = { error: 'rotation error: ' + e };
	}
	_common.release_owned_lock(lock);
	return res;
}

// ── Uplink reconcile ─────────────────────────────────────────────────────
// The other half of burrow.underlay: what happens AFTER the gate. Run by
// the daemon on every tick and by the hotplug hook on every interface event
// (/etc/hotplug.d/iface/95-burrow), for every enabled instance with an
// endpoint:
//
//   * up — ask the kernel where its endpoint goes (underlay.leak), FIRST and
//     for every instance: no exemption covers a route through a tunnel, not
//     nohostroute=1 and not a tunlink set by hand. Through a tunnel it is a
//     leak, whoever caused it — a boot, a reload, a hand-run ifup, a stray
//     route in `main`: logged as one, taken down, and parked with a backoff
//     that grows per leak (P4). Pinned to NO_UPLINK only when nothing else
//     owns the tunlink question: a nohostroute instance is never pinned, a
//     user's tunlink is never rewritten. Otherwise an instance of ours with no
//     tunlink at all is pinned now, which takes effect at netifd's next setup
//     of it — exactly the setup an outage forces.
//   * down and waiting — parked by the gate or by a leak, pinned to NO_UPLINK,
//     or pinned by us to an interface that is gone: brought up through the
//     gate as soon as it would let it through (P3), possibly over another
//     uplink than before. A nohostroute instance taken down for a leak comes
//     back once the kernel's route to its endpoint no longer goes through a
//     tunnel — through `main`, as it always does, or nowhere (the guard).
//
//   * over a relay — held to more, up or down: what burrow.transport refuses is
//     taken down and kept down, and so is a tunnel that is up, or being set up,
//     without its relay (underlay.relay_lost), which comes back in the same
//     pass when it only has to leave by another uplink or needs a new relay.
//     netifd never starts one by itself, so one that is down is brought up
//     here, a boot included.
//
// An instance that is down for any other reason is not touched: that is the
// watchdog's, and an instance that is merely being set up (`pending`) is
// netifd's. Everything this commits is recorded and loaded through
// routing.activate_network, which also retries a reload that failed before.
const UPLINK_LOCK = _common.RUN_DIR + '/burrow_uplink.lock';
// Written by `burrow-uplink --uninstall` before it cleans up, and removed
// by the init script's start: while it exists the reconcile does nothing, so
// a removal that has to be retried is not undone in between (burrow.common,
// "Removal of the package").
const UNINSTALL_MARK = _common.UNINSTALL_MARK;
const hold_for_uninstall = _common.hold_for_uninstall;

// The removal's barrier, after the hold is set: every instance's rotation
// lock and then its instance lock (the one order every operation takes them
// in), and the uplink pass's lock, all held for the whole removal. Once the
// hold is set nothing new gets past burrow.registration with_instance, so
// waiting for these locks is waiting for the work that was already inside —
// an apply, a rotation, a renewal — to finish before anything is taken back.
// Each such operation is bounded (APPLY_MAX_RUNTIME, rotation included), so
// `wait_s` beyond that bound means something is wrong: the removal then fails
// and is retried, the hold staying in force.
// { ok: true, release } or { ok: false, error }.
// The wait runs on the monotonic clock: NTP stepping the wall clock back
// while the removal waits would otherwise add the whole step to it.
function monotonic() {
	let c = clock(true);
	return c ? c[0] + c[1] / 1e9 : time();
}

function quiesce_for_uninstall(uci, wait_s) {
	let deadline = monotonic() + wait_s;
	let held = [];
	let release = function() {
		for (let h in reverse(held))
			h.owned ? _common.release_owned_lock(h.token) : _common.release_lock(h.token);
		held = [];
	};
	let take = function(path, aged) {
		for (;;) {
			let t = aged ? _common.acquire_lock(path, aged) : _common.acquire_owned_lock(path);
			if (t) {
				push(held, { owned: !aged, token: t });
				return true;
			}
			if (monotonic() >= deadline || _common.stop_requested())
				return false;
			sleep(200);
		}
	};
	// An rpc write first: one may hold an instance's locks after this one
	// (an apply, a rotation), never in the opposite order.
	if (!take(_common.RPC_WRITE_LOCK)) {
		release();
		return { ok: false, error: 'a change made through the web interface is still running after ' + wait_s +
			' s; the removal is retried' };
	}
	for (let n in _common.list_instances(uci))
		if (!take(lock_path(n)) || !take(_registration.instance_lock_path(n))) {
			release();
			return { ok: false, error: n + ' is still busy after ' + wait_s + ' s; the removal is retried' };
		}
	if (!take(UPLINK_LOCK, 60)) {
		release();
		return { ok: false, error: 'the uplink pass is still running after ' + wait_s + ' s; the removal is retried' };
	}
	return { ok: true, release: release };
}

function commit_pending(uci) {
	uci.commit('network');
	_routing.owe_network();
}

// netifd's interfaces by name.
function by_interface(data) {
	let by = {};
	for (let i in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : []))
		if (type(i) == 'object' && type(i.interface) == 'string')
			by[i.interface] = i;
	return by;
}

// reconcile_one's body, under both locks and after the re-read.
function reconcile_locked(uci, name, by, data, leaked) {
	let s = load_settings(uci, name);
	let iface = s.interface;
	if (uci.get('burrow', name) == null || !s.enabled || uci.get('network', iface) == null) {
		_underlay.unpark(name);
		return 'inactive';
	}
	let nohost = _transport.user_nohostroute(uci, iface);
	let owner = _underlay.pin_owner(uci, iface);
	// Taken down for a leak, now or on an earlier tick while the lock was
	// busy: NO_UPLINK keeps every other path from starting it unpinned.
	let why = _underlay.waiting(name);
	if (why != null && index(why, 'leak: ') == 0 && !nohost && owner == 'none' &&
	    _underlay.set_pin(uci, iface, _underlay.NO_UPLINK)) {
		commit_pending(uci);
		owner = _underlay.pin_owner(uci, iface);
	}
	if (leaked)
		return 'leak';
	// Switched back to plain UDP and interrupted before the gate: the tunnel
	// still runs over the relay it had, or was just taken down with it.
	let old = (_transport.wanted(s) == _transport.UDP && _underlay.relayed(uci, iface) == null)
		? _transport.relay_state(iface) : null;
	let stale = old == 'running';
	// A peer that must not run (half a relay's, or another transport's than
	// the settings ask for) goes down and stays down until an apply.
	if (_apply.hold_transport(uci, s, by[iface] && (by[iface].up || by[iface].pending)) != null)
		return 'waiting';
	let ep = _routing.endpoint_literal(uci, iface);
	if (!ep)
		return 'no endpoint';
	let st = by[iface];
	// A registration generation the interface has not been brought up on:
	// owed whether the interface is down or still up on its previous one.
	let owed = _apply.owes_activation(uci, name);

	// Up, or on its way there, by a hand-run ifup for one: over a relay that is
	// only right while the relay carries it.
	// One that is not, is taken down, and brought back below when the gate has
	// another uplink or can start another relay.
	let lost = !(st && (st.up || st.pending)) ? null
		: stale ? 'the instance runs over UDP now, and its tunnel still uses a relay' : _underlay.relay_lost(uci, s, data);
	if (lost != null) {
		log(name + ': taking the tunnel down — ' + replace(lost, _transport.REASON, ''));
		run([ 'ifdown', iface ]);
		if (_transport.has_relay(uci, iface))
			_transport.relay_stop(uci, iface, stale);
	}
	if (lost == null && st && st.up) {
		// Up on what it is set to: nothing is left to hold. The one place that
		// lets go of a hold, and only the file changes: the tunnel runs on.
		if (_transport.wanted(s) == _transport.UDP && _transport.lift(uci, iface))
			commit_pending(uci);
		if (!nohost && owner == 'none') {
			let res = _underlay.pick(data, ep.addr);
			if (res.iface && _underlay.set_pin(uci, iface, res.iface)) {
				commit_pending(uci);
				_common.log(name + ': endpoint pinned to uplink ' + res.iface);
			}
		}
		_underlay.relay_tend(uci, s, data);
		if (_underlay.relayed(uci, iface) != null)
			_apply.refill_wan_default(iface, nohost ? null : uci.get('network', iface, 'tunlink'));
		if (!owed) {
			_underlay.unpark(name, 'connected');
			_underlay.forget_leaks(name);
			return 'up';
		}
	} else if (lost == null && st && st.pending) {
		return 'pending';
	}

	// Ours to bring back: what is waiting (parked by the gate, held after a
	// leak, a failed reload) and, for an instance we pin, a pin whose
	// interface is gone. One burrow holds (over a relay always) is never
	// netifd's to start, so it is ours too, until it is seen up. Whether it
	// may come back now is the gate's own decision — the leak hold included —
	// so the reconcile can be no more lenient than rotation, the watchdog or a
	// manual connect.
	let waiting = why != null || lost != null || ((stale || old == 'stopping') && !(st && st.up));
	let pin = uci.get('network', iface, 'tunlink');
	let gone = !nohost && owner == 'managed' &&
		(pin == _underlay.NO_UPLINK || !(by[pin] && by[pin].up));
	if (!waiting && !gone && !owed && !_transport.held(uci, iface))
		return 'down';
	let d = _underlay.decide(uci, s, data);
	if (!d.go) {
		_underlay.park(name, d.reason);
		return d.hold ? 'leak backoff' : 'waiting';
	}
	let via = d.to;
	let up = false, cu = null;
	if (owed) {
		cu = _apply.catch_up(uci, name, null, true);
		up = cu.caught_up;
	} else {
		up = bring_up(iface, uci);
	}
	if (up)
		_common.log(name + ': bringing the tunnel up' + (via ? ' through uplink ' + via : ''));
	// The gate let it through (and so cleared its park) but ifup failed: what
	// was owed stays owed, or the next tick would find nothing waiting and
	// never try again. A catch-up parks its own ifup failure, and the
	// generation it still owes brings it back here on its own.
	else if (!owed && !_apply.parked())
		_underlay.park(name, _apply.ACTIVATION_FAILED);
	return up ? 'brought up' : 'waiting';
}

// What a reconcile answers when the tunnel is up or on its way there, or when
// nothing could be told about it; after anything else it is down for now, and
// a relay has nothing to run for.
const TUNNEL_STAYS = [ 'up', 'brought up', 'pending', 'netifd did not answer' ];

function reconcile_one(uci, name, by, data) {
	// Safety first, and not behind any lock: a tunnel whose endpoint is
	// routed where it must not be goes down now, whatever else holds the
	// instance. Only the ifdown and the park record (tmpfs, read by the gate
	// before every bring-up) happen here; the persistent pin that keeps it
	// down follows under the lock below, from re-read settings.
	let s0 = load_settings(uci, name);
	let leaked = null;
	if (s0.enabled && uci.get('network', s0.interface) != null) {
		let ep0 = _routing.endpoint_literal(uci, s0.interface);
		let st0 = by[s0.interface];
		if (ep0 && st0 && st0.up) {
			leaked = _underlay.leak(data, ep0.addr, _underlay.relayed(uci, s0.interface));
			if (leaked) {
				_common.log(name + ': LEAK — ' + leaked + '; taking the tunnel down');
				_underlay.park_leak(name, leaked);
				run([ 'ifdown', s0.interface ]);
			}
		}
	}

	// Everything else under the rotation lock and then the instance lock
	// (the one order; rotation and the watchdog bring the instance up too),
	// every decision made from the configuration as it is once both are
	// held: an apply that changed the endpoint or the pin while this waited
	// is what the choice below is made from.
	let lock = _common.acquire_owned_lock(lock_path(name));
	if (!lock)
		return leaked ? 'leak' : 'busy';
	let out = 'waiting';
	try {
		let r = _registration.with_instance(name, function() {
			_apply.reread(uci);
			// The runtime state as it is now, too: what netifd reported
			// before the wait may be gone (the tunnel went down, an
			// activation failed meanwhile).
			// Nothing is brought back for an instance whose account is being
			// changed (burrow.account): its tunnel stays down until then.
			if (uci.get('burrow', name, 'account_pending') != null)
				return 'the change of account is not finished';
			let now = _routing.netifd_dump();
			if (now == null)
				return 'netifd did not answer';
			let r = reconcile_locked(uci, name, by_interface(now), now, leaked);
			let iface = load_settings(uci, name).interface;
			if (index(TUNNEL_STAYS, r) < 0 && index([ null, 'idle' ], _transport.relay_state(iface)) < 0)
				leaked ? _transport.relay_stop(uci, iface) : _transport.relay_quit(uci, iface, r == 'inactive');
			if (index(TUNNEL_STAYS, r) < 0)
				_apply.return_wan_default(iface);
			return r;
		}, _registration.io.tick_wait_ms);
		out = (type(r) == 'string') ? r : (leaked ? 'leak' : 'busy');
	} catch (e) {
		_common.log(name + ': bringing the tunnel up failed: ' + e);
	}
	_common.release_owned_lock(lock);
	return out;
}

// Stop what relays are left without an instance to run for: after a verb that
// was interrupted, or a stop that did not succeed. Asked again under the lock
// of the instance the interface belongs to, if there is one.
function sweep_relays(uci) {
	for (let iface in _transport.relay_leftovers(uci)) {
		let left = iface, owner = null;
		let clean = function() {
			_apply.reread(uci);
			if (index(_transport.relay_leftovers(uci), left) >= 0)
				_transport.relay_clear(uci, left, owner != null && load_settings(uci, owner).enabled);
			return null;
		};
		owner = filter(_common.list_instances(uci), (n) => load_settings(uci, n).interface == left)[0];
		if (owner != null)
			_registration.with_instance(owner, clean, _registration.io.tick_wait_ms);
		else
			clean();
	}
}

// Returns { <instance>: what was done } or { skipped: why }.
function uplink_reconcile(uci) {
	if (_common.uninstall_held())
		return { skipped: 'the package is being removed' };
	let lock = acquire_lock(UPLINK_LOCK, 60);
	let refused = lock ? null : _common.lock_refused();
	if (refused != null)
		return { skipped: 'the private directory cannot be used: ' + refused };
	if (!lock)
		return { skipped: 'already running' };
	let out = {}, firewall_commit_failed = false;
	try {
		uci = uci || cursor();
		let data = _routing.netifd_dump();
		if (data == null) {
			out = { skipped: 'netifd did not answer' };
		} else {
			let by = by_interface(data);
			// The endpoint guards first, for every instance — nohostroute ones
			// and disabled ones (which lose theirs) included. Bring_up keeps
			// them current for every package ifup; this covers the instances
			// no package ifup has touched since this version was installed.
			// With them the steering rules are brought to the table their
			// interface's routes are in (routing align_steer_tables): a router
			// an earlier version left with the two apart is repaired by the
			// first pass after the upgrade, with one netifd reload and no
			// restart of the interface.
			// Each under that instance's lock, committed before it is let
			// go: a deletion of the instance can then not land between
			// reading its settings and writing its guard or DNS include,
			// which would leave either behind for an instance that no longer
			// exists. A busy instance keeps its state until the next tick.
			// A process tunnel is not this pass's: its uplink is the reconcile's
			// (burrow.reconcile), and nothing of it comes up but through the
			// gate of burrow.process.
			for (let n in _common.list_instances(uci))
				_registration.with_instance(n, function() {
					_apply.reread(uci);
					if (uci.get('burrow', n) != null && !_tunnel.is_process(uci, n)) {
						let s = load_settings(uci, n);
						let c = _routing.reconcile_endpoint_guard(uci, s);
						// And the hold on one that must not run, before the
						// first commit of this pass (burrow.transport).
						if (s.enabled && _transport.inhibit(uci, s))
							c = true;
						let ifn = _common.validate_interface(s.interface);
						if (ifn && _routing.align_steer_tables(uci, ifn))
							c = true;
						if (c)
							commit_pending(uci);
						let resolved = _instance.resolve(uci, n);
						if (resolved.ok) {
							let dns = _routing.refresh_steer_dns(uci, resolved.s);
							for (let note in dns.notes)
								log('routing: ' + note);
							if (dns.failed)
								out.firewall = 'could not prepare the steered DNS protection; the update stays retryable';
							if (dns.changed_firewall) {
								let record = _routing.owe_committing([ 'firewall' ], () => uci.commit('firewall'));
								if (record.tokens == null || record.done !== true) {
									firewall_commit_failed = true;
									out.firewall = 'could not record and commit the steered DNS firewall include; its reload stays owed';
								}
							}
						}
					}
					return null;
				}, _registration.io.tick_wait_ms);
			for (let n in _common.list_instances(uci))
				if (!_tunnel.is_process(uci, n))
					out[n] = reconcile_one(uci, n, by, data);
			sweep_relays(uci);
			// One reload for whatever this run committed — and for anything an
			// earlier run committed whose reload failed. With nothing owed,
			// nothing runs. A bring_up above has already loaded its own.
			_routing.activate_network();
		}
		if (!firewall_commit_failed && !_routing.activate_firewall())
			out.firewall = 'the firewall refused the steered DNS rules; the reload stays owed';
	} catch (e) {
		out = { error: '' + e };
	}
	release_lock(lock);
	return out;
}

return { ROTATE_MAX_RUNTIME, ROLLBACK_RESERVE, shuffle, current_key, plan_candidates, read_state, record, last_attempt_ts, mark_attempt, rotate,
	uplink_reconcile, hold_for_uninstall, quiesce_for_uninstall, UNINSTALL_MARK };
