// SPDX-License-Identifier: MIT
// Pure scheduling decisions for the burrow procd daemon. Kept separate
// from the uloop event loop so the timing logic can be unit-tested offline.

'use strict';

const _common = require('burrow.common');
const WATCHDOG_GRACE = _common.WATCHDOG_GRACE,
      WATCHDOG_COOLDOWN_BASE = _common.WATCHDOG_COOLDOWN_BASE,
      WATCHDOG_COOLDOWN_MAX = _common.WATCHDOG_COOLDOWN_MAX;
const _registration = require('burrow.registration');

// Refresh when the interval has elapsed since `last_cache`, the last refresh.
function should_refresh(settings, last_cache, now) {
	// Nothing known (0): refresh, whatever the clock says. A router's clock
	// sits near zero until NTP sets it, and `now - 0` would then look recent.
	if (type(last_cache) != 'int' || last_cache <= 0)
		return true;
	// Remembered from a clock that was ahead and has since been set back:
	// stale, rather than waiting for the clock to catch up with it.
	if (last_cache > now)
		return true;
	return (now - last_cache) >= settings.cache_refresh_interval;
}

// When a provider's list on disk was built, from its own record
// (`cached_at_epoch`, burrow.cache): the last refresh a freshly started
// daemon knows of. 0 — refresh at once — for a cache that is missing, could
// not be read or parsed (burrow.cache read_cache answers null), carries no
// usable timestamp, or claims a time ahead of the clock: a list that cannot
// say how old it is is treated as old.
function cache_refreshed_at(doc, now) {
	let at = (type(doc) == 'object') ? doc.cached_at_epoch : null;
	return (type(at) == 'int' && at > 0 && at <= now) ? at : 0;
}

// The daemon's refresh decision for one provider's list on one tick.
// `seen` is the daemon's memory of when it last started a refresh, per
// provider; it is empty after every start, and procd restarts the daemon on
// every configuration change. So a provider it has not seen yet is seeded
// from the list's own timestamp (`read_doc()`, called only then): a restart
// refreshes only a list that is missing, unreadable or older than
// `cache_refresh_interval`, instead of re-downloading every list on every
// save. Records the refresh it decides on.
function cache_refresh_due(seen, pid, settings, now, read_doc) {
	if (seen[pid] == null)
		seen[pid] = cache_refreshed_at(read_doc(), now);
	if (!should_refresh(settings, seen[pid], now))
		return false;
	seen[pid] = now;
	return true;
}

// The lists due for a refresh on this tick, in order (cache_refresh_due for
// each list key of `ids`; `read_head(id)` reads one list's header). None
// while the daemon's previous refresh task is still running (`busy`): the
// daemon keeps at most one refresh worker, which takes the due lists one
// after another, and a tick never starts a second one beside it. Nothing is
// recorded for a tick that refreshes nothing, so a list skipped for that
// reason is still due on the next.
//
// `want_tier(id)`, when given, is the highest tier among the signed-in
// accounts sharing list `id` (null for a list that is not tiered): a list
// fetched with a lower one is incomplete for that account. `cover` is the
// daemon's memory of its coverage attempts, per list { tier, at }, kept
// apart from `seen`: a tier the list has not been fetched for yet is due on
// the first tick that sees it, whenever the list was last refreshed; a
// second attempt for the same tier waits COVERAGE_RETRY seconds, so a fetch
// that keeps falling short does not run every tick.
const COVERAGE_RETRY = 300;

// Whether the daemon reads an account's plan tier on this tick: at most once
// per `interval` (cache_refresh_interval), counted both from the tier last
// recorded (`snapshot`, burrow.common account_tier) and from the last
// attempt (`tried_at`, the daemon's own memory), so a plan that cannot be
// read — unknown, or known and stale — is asked for again no sooner than a
// known one would be. The tier already recorded stays in use meanwhile.
function tier_read_due(snapshot, tried_at, now, interval) {
	if (type(tried_at) == 'int' && now - tried_at < interval)
		return false;
	return type(snapshot) != 'object' || now - snapshot.at >= interval;
}

function due_lists(seen, ids, settings, now, read_head, busy, want_tier, cover) {
	let out = [];
	if (busy)
		return out;
	cover = cover || {};
	for (let id in ids) {
		let want = want_tier ? want_tier(id) : null;
		let h = (type(want) == 'int') ? read_head(id) : null;
		let got = h ? h.fetched_tier : null;
		if (h && (type(got) != 'int' || got < want)) {
			let c = cover[id];
			if (type(c) != 'object' || c.tier !== want || now - c.at >= COVERAGE_RETRY) {
				cover[id] = { tier: want, at: now };
				seen[id] = now;
				push(out, id);
				continue;
			}
		} else {
			delete cover[id];
		}
		if (cache_refresh_due(seen, id, settings, now, function() { return read_head(id); }))
			push(out, id);
	}
	return out;
}

// `hm` is the current local time as "HH:MM". Rotation only runs when the
// instance is enabled, rotation is on, and no fixed server is pinned.
function should_rotate(settings, last_rotate, now, hm) {
	if (!settings.enabled || !settings.rotation_enabled)
		return false;
	if (_common.exit_pinned(settings))
		return false;
	if (settings.rotation_mode == 'time')
		return (hm == settings.rotation_time && (now - last_rotate) > 90);
	return (now - last_rotate) >= (settings.rotation_interval * 60);
}

// Epoch of the next scheduled rotation, or null when rotation cannot run
// (disabled, pinned). Mirrors the should_rotate gating.
function next_rotation(settings, last_rotate, now) {
	if (!settings.enabled || !settings.rotation_enabled)
		return null;
	if (_common.exit_pinned(settings))
		return null;
	if (settings.rotation_mode == 'time') {
		let hm = split(settings.rotation_time, ':');
		let tm = localtime(now);
		tm.hour = int(hm[0]);
		tm.min = int(hm[1]);
		tm.sec = 0;
		let t = timelocal(tm);
		if (t <= now) {
			tm.mday += 1; // timelocal() normalizes month/year overflow
			t = timelocal(tm);
		}
		return t;
	}
	let base = (last_rotate && last_rotate > 0) ? last_rotate : now;
	let t = base + settings.rotation_interval * 60;
	return t < now ? now : t;
}

// True when an instance's key registration should be renewed now: when the
// provider said (refresh_at), else a margin before it expires
// (burrow.registration renew_at). A registration that never expires, or an
// instance that has none yet, is not renewed — the first registration
// happens on apply. Session upkeep is not decided here at all: the daemon
// calls the provider's maintain() on every tick, and the provider decides
// cheaply whether anything is due.
function should_renew_registration(rec, now) {
	return _registration.due(rec, now);
}

// Watchdog decision: recover a persistently unhealthy instance by rotating
// away from the dead server. Requires the master switch and the per-instance
// watchdog option; a pinned server disables it (mirrors should_rotate). The
// grace period absorbs transient rekeys and the post-apply connecting
// window; the cooldown backs off exponentially per failed attempt so a dead
// pool is not hammered. All timers come from the persisted per-instance
// state: `degraded_since` (0 = healthy), `last_recover` (0 = never), `fails`.
// States that may trigger a watchdog recovery. The grace period gives a fresh
// connection time to complete its first handshake.
function is_unhealthy(state) {
	return state == 'connecting' || state == 'degraded' ||
		state == 'disconnected';
}

function should_recover(settings, state, degraded_since, last_recover, fails, now) {
	if (!settings.enabled || !settings.watchdog)
		return false;
	if (_common.exit_pinned(settings))
		return false;
	if (!is_unhealthy(state))
		return false;
	if (!degraded_since || now - degraded_since < WATCHDOG_GRACE)
		return false;
	// Clamp the shift so a long-dead instance cannot overflow it.
	let shift = fails > 0 ? fails - 1 : 0;
	if (shift > 20)
		shift = 20;
	let cooldown = WATCHDOG_COOLDOWN_BASE * (1 << shift);
	if (cooldown > WATCHDOG_COOLDOWN_MAX)
		cooldown = WATCHDOG_COOLDOWN_MAX;
	return last_recover == 0 || now - last_recover >= cooldown;
}

// Next watchdog timers from the observed state transition. Inactive,
// unconfigured, and connected instances start with a clean recovery episode.
// `st` is { degraded_since, last_recover, recover_fails } from persisted
// state.
function watchdog_update(state, st, now, active) {
	let ds = (st && st.degraded_since > 0) ? st.degraded_since : 0;
	let last = (st && st.last_recover > 0) ? st.last_recover : 0;
	let fails = (st && st.recover_fails > 0) ? st.recover_fails : 0;
	if (!active || state == 'connected' || state == 'not_configured')
		return { degraded_since: 0, last_recover: 0, recover_fails: 0 };
	if (is_unhealthy(state) && ds == 0)
		ds = now;
	return { degraded_since: ds, last_recover: last, recover_fails: fails };
}

// Fold a completed recovery worker result into the failure counter. Losing
// the rotation-lock race is not a recovery failure; the active worker owns
// it.
function watchdog_result_update(result, fails) {
	let n = (type(fails) == 'int' && fails > 0) ? fails : 0;
	if (result && result.ok)
		return n;
	if (result && result.skipped && result.reason == 'rotation already running')
		return n;
	// Parked by the underlay gate: no uplink covers the endpoint. No server
	// was tried, so none failed, and counting it would leave the instance a
	// long cooldown behind when the uplink returns.
	if (result && result.skipped && result.waiting_for_uplink)
		return n;
	return n + 1;
}

// How long a stop of burrow-service's jobs gives them to end on SIGTERM
// before what is left is killed, and how long it then waits for that, in
// seconds on the monotonic clock: together well inside procd's five seconds
// between its SIGTERM and its SIGKILL.
const STOP_TERM_S = 1.5;
const STOP_KILL_S = 0.6;

// Stop the jobs whose processes `io.scan()` lists ({ pid: identity }: each
// job child and everything under it). Each process is sent SIGTERM once, as
// it is first seen; what is still running at STOP_TERM_S, measured on
// `io.mono()` and not by counting the pauses (the scans take time too), is
// killed, and that is waited for up to STOP_KILL_S more. Only with no clock
// at all (`io.mono()` null) are the pauses counted instead: a stop still
// ends, if later on a loaded router.
//
// What this cannot reach: a process that left the tree before it was first
// seen (one that double-forked): it can outlive the stop, with any lock it
// holds. burrow itself never starts one, and procd does not clean up after
// one either: on OpenWrt 24.10 and 25.12 it signals the daemon's own pid
// only. Every process ever
// seen is kept by its identity, so one whose parent went first is still
// found and a pid taken over by another process is never touched.
// `io.alive(pid, id)` says whether it still runs; `io.signal(sig, pids)`
// sends; `io.sleep(ms)` pauses; `io.log(msg)` says what was killed.
// Returns the pids killed.
function stop_jobs(io) {
	let seen = {}, told = {};
	let alive = function() {
		for (let p, id in io.scan())
			if (seen[p] == null)
				seen[p] = id;
		let out = [];
		for (let p, id in seen)
			if (io.alive(p, id))
				push(out, p);
		return out;
	};
	let start = io.mono(), ticks = 0;
	// Seconds since `from`: on the clock, or by the pauses when there is none.
	let since = function(from, from_ticks) {
		let t = io.mono();
		return (t == null || from == null) ? (ticks - from_ticks) * 0.05 : t - from;
	};
	for (;;) {
		let left = alive();
		if (!length(left))
			return [];
		let fresh = filter(left, (p) => !told[p]);
		for (let p in fresh)
			told[p] = true;
		if (length(fresh))
			io.signal('TERM', fresh);
		if (since(start, 0) >= STOP_TERM_S) {
			io.log('stopping: killing what did not end in time: ' + join(', ', left));
			io.signal('KILL', left);
			let gone = io.mono(), gone_ticks = ticks;
			while (length(alive()) && since(gone, gone_ticks) < STOP_KILL_S) {
				io.sleep(50);
				ticks++;
			}
			return left;
		}
		io.sleep(50);
		ticks++;
	}
}

// A job of the daemon that runs one at a time (the endpoint underlay's
// reconcile, started at every tick): still running this long after its
// start, it is said once.
const JOB_STUCK_S = 12 * _common.TICK_MS / 1000;

// Whether the job kept in `slot` ({ task, since, said }, filled here; the
// caller stores the task it starts in slot.task) is due at monotonic second
// `now`: not while the last one still runs (`alive(task)`), so they never
// pile up behind something that holds one; one that has run JOB_STUCK_S is
// said once through `log`, as `what`.
function job_due(slot, alive, now, log, what) {
	if (slot.task != null && alive(slot.task)) {
		if (!slot.said && type(slot.since) == 'int' && type(now) == 'int' && now - slot.since >= JOB_STUCK_S) {
			slot.said = true;
			log(sprintf('%s has run for %d s: none other is started until it ends', what, now - slot.since));
		}
		return false;
	}
	slot.task = null;
	slot.since = now;
	slot.said = false;
	return true;
}

return {
	STOP_TERM_S, STOP_KILL_S, stop_jobs, JOB_STUCK_S, job_due,
	should_refresh, cache_refreshed_at, cache_refresh_due, due_lists, COVERAGE_RETRY, tier_read_due, should_rotate, next_rotation,
	should_recover,
	watchdog_update, watchdog_result_update,
	should_renew_registration
};
