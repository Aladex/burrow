// SPDX-License-Identifier: MIT
// Recovery of a process tunnel: the supervision of its engine, run by the
// daemon's tick after the instance's reconcile and the probe of its engine
// (burrow.reconcile tick_jobs). It is not the watchdog's change of server:
// it never rotates, so a pinned server, a single location or the watchdog
// off change nothing here. Each tick at most one of these, in this order:
//
//   1. registration_expired (registration_due ahead of the expiry): the
//      instance's registration is renewed first, before anything else (a
//      renewal, not a forced fetch), then the instance reconciled. A failed
//      renewal leaves the credentials in use as they are and is tried again
//      later (5 min, doubling, at most 1 h); while it waits the rest below
//      goes on. A renewal the provider answers `busy` (another caller is
//      fetching the account's credentials) is no failure: nothing is
//      counted, and it is looked at again the next tick. A renewal that
//      answers, but with a record that is still due (the provider had no
//      later time to give), is stored and reconciled and keeps the wait of
//      a failed one, so it is not asked again every tick. A record stored
//      after the present time (the clock was set back), and not due by its
//      own times, is renewed too: its times are of the clock before. That
//      trigger has a ladder of its own (the same steps): a renewal it caused
//      that brings no later expiry waits on it, so a clock that keeps going
//      back is answered on that ladder, not every tick, and never delays a
//      renewal the record's own times make due.
//   2. process_down: procd gave up on the engine of the generation intended
//      to run (the publisher records the give-up, its generation, and keeps
//      the engine out for a backoff), or that generation keeps exiting fast
//      (three restarts within 10 min): the credential ladder, when its last
//      run is older than an hour. The engine starts again after the
//      backoff; one that got new credentials starts again at once (the
//      ladder lifts the backoff). The backoff is the publisher's answer to
//      the give-up, not a reason to forget it: while the reconcile holds
//      the engine out for it, its intent says "backed off" and names the
//      generation it holds out; when that is the one given up on, its
//      give-up is taken and its exits are kept across the backoff. A
//      give-up or exits of another generation (the configuration changed
//      meanwhile), or with none named, or while nothing is to run for any
//      other reason (disabled, deleted, no credentials), are dropped.
//   3. dead_path: the engine of the generation intended runs but its probe
//      misses (two misses in a row of that very process). One episode, on
//      the process it began with:
//        a. SIGHUP, once (the engine reconnects);
//        b. 60 s later, with a miss of that process since the SIGHUP: a
//           restart of the same generation (TERM to the process, procd
//           starts it again); a process that is still itself 10 s after
//           its TERM gets a KILL, and the episode has failed (the path is
//           still dead and the engine does not end);
//        c. 60 s after the restart, with a miss of the process procd
//           started for it: the episode failed. No result of that process
//           within 120 s ends the episode, not counted.
//      A success through the tunnel ends the episode. A process that
//      replaced the engine otherwise (not by the episode's restart) ends
//      the episode too and is observed afresh. A record that is missing or
//      of another process is no result, never a miss. After a second
//      failed episode, the credential ladder. The restarts the recovery
//      causes (its TERM or KILL, then procd's new process) are not exits
//      of the engine: they never count as fast exits. One more failed
//      episode after that ladder, and the in-place recovery has failed
//      as a whole: a change of server is asked of the tick (its answer
//      carries `server_change`), which only the watchdog's gate lets
//      through (burrow.reconcile tick_jobs); this module never rotates,
//      and recovery goes on in place from the start of a new cycle.
//
// Every identity is taken as it is when acted on: a signal is sent under
// the publication lock (the publisher and the stop protocol act on the
// engine under it), only when the published engine and its process are
// still the ones the step concerns.
//
// The credential ladder, through the provider's contract
// (register_key(ctx, null, prev, opts)), with a reconcile after each rung,
// only for an instance that has a stored registration (`prev`): the
// recovery never makes a first registration, so one that finds none (a
// teardown forgot it, the credentials were cleared) does nothing and says
// so:
//   1. a forced fetch ({ force: true });
//   2. only when that answered `changed: false` and the engine shows auth
//      evidence: a line "Authorization Required" logged within the last 10
//      min as `<program>[<pid>]` (the tag in its place: after the date and
//      the facility.level, nowhere else in the line) of one of this
//      instance's engine processes
//      (the engine's program name, a pid that was the engine, at a time
//      within that process's life as the engine: from its start to the
//      first look that found it gone or replaced, or to now while it
//      runs), and not of a pid another instance records as its engine at
//      that time, a new app id ({ force: true, new_app_id: true }). The
//      provider honours that at most once per account per day. Without the
//      evidence an engine that does not get through has a server problem,
//      which only a change of server (the watchdog's) can help: the ladder
//      stops there. A system log that cannot be read (or is over its cap)
//      is no answer either way: nothing is decided on it. Nor is a stored
//      record that is no longer the one rung 1 left (another operation
//      stored one meanwhile): the evidence is about the credentials of
//      before.
// A rung the provider answers `busy` (another caller is fetching the
// account's credentials) is no failure either: the ladder is not spent (its
// time and rung are put back as they were) and goes on the next tick from
// that rung (the second without the first again), while the generation it
// was for is still the one intended.
// What a rung or a renewal answers is checked against the contract
// (validate_registration, the provider's capabilities) and stored under
// the instance lock, the record read again under it: only while the
// instance is still a process instance of the same provider and account
// and its registration is still the one the request was sent with
// (burrow.registration's rule for every writer of the store). Anything
// else stores nothing: no success, no lift. The provider call itself runs
// outside the lock, so an answer that is then not stored is a call spent:
// for the second rung that is the day's new app id, which exists at the
// provider and nowhere here (rare: the lock is waited for, and the record
// changes only by an operation of the user). Credentials count as new only
// once stored; only then is the backoff lifted, and the renewal done.
//
// The state is in the private directory of the run directory
// (burrow.common private_path: burrow_recover_<instance>.json, tmpfs),
// where no other user can make or plant a name; times in it monotonic;
// nothing here outlives a reboot. A step that acts is stored before it
// acts; when the state cannot be stored nothing is done and the debt is
// said once per cause: what was said is kept in a mark beside the state
// and in memory, which the daemon carries from job to job (note), so a
// directory that cannot be written at all does not get the debt said at
// every tick. One recovery of an instance at a time (a lock beside the
// state; a tick that finds it held, or cannot have it, does nothing). The commands it
// runs (kill, logread) are bounded in time, and so is every lock wait by
// the deadline in force.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, unlink, lsdir } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const E = require('burrow.engine');
const P = require('burrow.probe');

// Misses of the running engine, in a row, that open an episode.
const DEAD_MISSES = 2;
// After the SIGHUP, the restart; after the restart, the episode's end.
const HUP_WAIT_MS = 60000;
const RESTART_WAIT_MS = 60000;
// After the restart, the longest wait for any answer of the new process.
const RESTART_MOST_MS = 120000;
// After a TERM, how long the same process may still be there before the
// KILL.
const KILL_AFTER_MS = 10000;
// Failed episodes before the credential ladder.
const LADDER_EPISODES = 2;
// What is said when an episode fails after the ladder of its cycle.
const CYCLE_FAILED = 'the in-place recovery failed after the credential ladder: a change of server is asked';
// process_down runs the ladder at most once in this.
const LADDER_SPACING_MS = 3600000;
// Restarts of one generation within this window that count as fast exits.
const FAST_EXITS = 3;
const FAST_WINDOW_MS = 600000;
// Auth evidence counts for this long.
const AUTH_WINDOW_S = 600;
const AUTH_TEXT = 'Authorization Required';
// A failed renewal is tried again after this, doubling, at most the most.
const RENEW_RETRY_FIRST_MS = 300000;
const RENEW_RETRY_MOST_MS = 3600000;
// The longest wait for the publication lock before a signal (none sent
// when it cannot be had: the next tick tries again).
const SIGNAL_LOCK_WAIT_MS = 2000;
// The longest a signal (kill) may take.
const SIGNAL_MOST_MS = 2000;
// The longest the read of the system log may take, and its size at most:
// only the lines with AUTH_TEXT are read (logread -e), so the cap is
// reached only by a log flooded with them, which then reads as no log.
const LOGREAD_MOST_MS = 3000;
const LOGREAD_MOST = 262144;
// Clock ticks per second of a process's start time (/proc/<pid>/stat):
// USER_HZ, 100 on every architecture OpenWrt runs on.
const CLK_TCK = 100;

// The JSON object in a file of the private directory, read as every state
// file there is (burrow.common read_own): only a regular file of ours with
// one link, opened without blocking; null otherwise.
function load_own(path) {
	let raw = (path != null) ? _common.read_own(path) : null;
	if (raw == null)
		return null;
	try {
		let v = json(raw);
		return (type(v) == 'object') ? v : null;
	} catch (e) {
		return null;
	}
}

// Whether stored record `a` is still `b` (both none, or the same
// registration of the same provider and account, registered at the same
// time, of the same generation of the store: two records stored within one
// second, the same registration in both, are still two).
function record_key(r) {
	return sprintf('%J', [ r.provider, r.account || null, r.registration, r.registered_at, r.gen ]);
}
function same_record(a, b) {
	if (a == null || b == null)
		return a == null && b == null;
	return record_key(a) == record_key(b);
}

// The debt last said per instance, in this process: the daemon keeps it
// from job to job (note), each job starting with the daemon's copy.
let said = {};

// What a test may replace.
const io = {
	// The publication's state (burrow.publish read_pubstate): { instances:
	// {} } when there is none, null when it is unknown.
	pubstate: function() {
		let rd = require('burrow.publish').read_pubstate();
		return (rd.state == 'unknown') ? null : ((rd.state == 'valid') ? rd.ps : { instances: {} });
	},
	// The intent of `iface` (burrow.publish read_intent): {} when there is
	// none, null when it is unknown.
	intent: function(iface) {
		let ri = require('burrow.publish').read_intent(iface);
		return (ri.state == 'unknown') ? null : ((ri.state == 'valid') ? ri.intent : {});
	},
	identity: function(pid) { return E.identity(pid); },
	kill: function(pid, sig) {
		return _common.run_bounded([ 'kill', '-s', sig, '' + pid ], SIGNAL_MOST_MS, 0).code === 0;
	},
	// Runs `fn` under the publication lock (burrow.publish under_lock), the
	// one the publisher and the stop protocol act on the engine under.
	locked: function(fn) { return require('burrow.publish').under_lock(fn, SIGNAL_LOCK_WAIT_MS); },
	mono_ms: function() {
		let c = global.clock(true);
		return (type(c) == 'array') ? c[0] * 1000 + int(c[1] / 1000000) : null;
	},
	now: time,
	log: function(msg) { _common.log(msg); },
	registration: function(name) { return require('burrow.registration').read(name); },
	// The provider's register_key for instance `name`, through the
	// contract: (ctx, null, `prev`, opts), `prev` the stored record the
	// request is sent with (or null).
	register: function(uci, name, opts, prev) {
		let I = require('burrow.instance');
		let res = I.resolve(uci, name);
		if (type(res) != 'object' || res.provider == null)
			return { ok: false, error: { code: 'provider', message: 'the provider is unavailable' } };
		return I.call(res.provider, 'register_key', { instance: name, settings: res.s, uci: uci },
			[ null, (type(prev) == 'object') ? prev.registration : null, opts ]);
	},
	// Stores `registration`, what a rung or a renewal sent with stored
	// record `prev` answered: true when stored, else why not. Never for a
	// request sent with none. Checked against the contract first; then
	// under the instance lock, with the configuration and the record read
	// again under it, stored only while the instance is still a process
	// instance of the same provider and account and its record is still
	// `prev`.
	record: function(uci, name, registration, prev) {
		if (prev == null)
			return 'the request was sent without a stored registration: the recovery never makes a first one';
		let R = require('burrow.registration');
		let I = require('burrow.instance');
		let C = require('burrow.contract');
		let res = I.resolve(uci, name);
		if (type(res) != 'object' || res.provider == null)
			return 'the provider is unavailable';
		let caps = res.caps || res.provider.capabilities;
		let bad = C.validate_registration(registration, caps);
		if (length(bad))
			return 'the registration answered is not usable (' + bad[0] + ')';
		let provider = res.provider.id, account = (res.s && res.s.account) ? res.s.account : null;
		let w = R.with_instance(name, function() {
			let u = cursor();
			let now = I.resolve(u, name);
			// The owner the request was sent for is `prev`'s.
			if (!require('burrow.tunnel').is_process(u, name) || type(now) != 'object' || now.provider == null ||
			    now.provider.id != provider || ((now.s && now.s.account) ? now.s.account : null) != account ||
			    !R.same_owner(prev, now))
				return 'the instance is no longer the one the request was made for';
			let rc = R.read_record(name);
			if (rc.state == 'unknown')
				return 'the registration store cannot be read (' + rc.why + ')';
			let cur = rc.rec;
			if (!same_record(cur, prev))
				return 'the stored registration changed meanwhile';
			return R.record(name, provider, registration, null, null, (cur != null) ? cur.gen : null, account) === true
				? true : 'the registration could not be written';
		});
		if (w === true || type(w) == 'string')
			return w;
		return 'another operation of the instance holds it';
	},
	// The wall-clock time process `tag` started, or null when it is not of
	// this boot.
	started: function(tag) {
		let b = trim(readfile('/proc/sys/kernel/random/boot_id') || '');
		let m = match(readfile('/proc/stat') || '', /(^|\n)btime ([0-9]+)/);
		if (type(tag) != 'object' || b == '' || b !== tag.boot || !m || !match(tag.start || '', /^[0-9]+$/))
			return null;
		return int(m[2]) + int(int(tag.start) / CLK_TCK);
	},
	reconcile: function(name) { return require('burrow.reconcile').reconcile(name, { wait_ms: 0 }); },
	lift_backoff: function(name) { return require('burrow.publish').lift_backoff(name); },
	// The lines of the system log that hold AUTH_TEXT, or null when the
	// log could not be read whole (not run, failed, over its cap).
	logread: function() {
		let r = _common.run_bounded([ 'logread', '-e', AUTH_TEXT ], LOGREAD_MOST_MS, LOGREAD_MOST);
		return (r.code === 0) ? r.stdout : null;
	}
};

// The recovery's files (its state, its lock, the debt last said) are in
// the private directory (burrow.common private_path), where no other user
// can make or plant a name: path `file` there, or null when that directory
// cannot be used (said once in the log; nothing is then recovered).
function own_path(file) {
	return _common.private_path(file).path;
}

function state_path(name) {
	return own_path('burrow_recover_' + name + '.json');
}

function lock_path(name) {
	return own_path('burrow_recover_' + name + '.lock');
}

// Where the debt last said is kept, so it is said once per cause.
function debt_path(name) {
	return own_path('burrow_recover_' + name + '.debt');
}

// The recovery state of instance `name`, as read (for the status).
function state(name) {
	return _common.validate_instance(name) ? load_own(state_path(name)) : null;
}

const MONTHS = [ 'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec' ];

// The wall-clock time of a logread line ("Www Mmm dd hh:mm:ss yyyy ...",
// local time), or null.
function line_time(line) {
	let m = match(line, /^[A-Z][a-z][a-z] ([A-Z][a-z][a-z]) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4}) /);
	if (!m)
		return null;
	let mon = index(MONTHS, m[1]);
	if (mon < 0)
		return null;
	return timelocal({ year: int(m[6]), mon: mon + 1, mday: int(m[2]), hour: int(m[3]), min: int(m[4]),
		sec: int(m[5]) });
}

function base_name(path) {
	return (type(path) == 'string') ? replace(path, /^.*\//, '') : null;
}

// The end of engine process `e`'s span: the first look that found it gone
// or replaced, or, while it runs, the last look that found it.
function span_end(e) {
	return (type(e.end) == 'int') ? e.end : e.last;
}

// Whether text `log` (logread's) holds auth evidence of the instance's
// engine processes `engines` ({ pid, prog, first, last, end? } each: a
// process that was the instance's engine from `first`, its start, to
// span_end, wall clock) at wall time `now`: a line "Authorization
// Required" written by `<prog>[<pid>]:` of one of them (as the tag of the
// line, right after its date and facility.level), at a time within
// that span and within AUTH_WINDOW_S of now, and not at a time another
// instance records that pid as its engine (`others`: { pid, first, end },
// `first` null for one whose start is not known: all of its past). A line
// that cannot be told to be one of theirs is no evidence.
function auth_evidence(log, engines, now, others) {
	if (type(log) != 'string' || type(engines) != 'array' || !length(engines))
		return false;
	others = (type(others) == 'array') ? others : [];
	for (let line in split(log, '\n')) {
		if (index(line, AUTH_TEXT) < 0)
			continue;
		// The tag in its place: the date, the facility.level, then the tag.
		let m = match(line, /^[A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4} [a-z0-9]+\.[a-z]+ ([A-Za-z0-9_.\/-]+)\[([0-9]+)\]: /);
		if (!m)
			continue;
		let t = line_time(line);
		if (t == null || t > now || now - t > AUTH_WINDOW_S)
			continue;
		let prog = base_name(m[1]), pid = int(m[2]);
		let foreign = false;
		for (let o in others)
			if (type(o) == 'object' && o.pid === pid && (type(o.first) != 'int' || t >= o.first) &&
			    (type(o.end) != 'int' || t <= o.end))
				foreign = true;
		if (foreign)
			continue;
		for (let e in engines)
			if (type(e) == 'object' && e.pid === pid && type(e.prog) == 'string' && e.prog === prog &&
			    type(e.first) == 'int' && type(span_end(e)) == 'int' && t >= e.first && t <= span_end(e))
				return true;
	}
	return false;
}

function same_id(a, b) {
	return type(a) == 'object' && type(b) == 'object' && a.pid === b.pid && a.start === b.start && a.boot === b.boot;
}

// The program name of the engine of generation `gen`, from the intent.
function prog_of(intent, gen) {
	return (type(intent) == 'object' && intent.gen === gen && type(intent.argv) == 'array') ? base_name(intent.argv[0])
		: null;
}

// The instance's engine processes seen within AUTH_WINDOW_S (st.engines),
// with the one published (`tag`) at wall time `now`, alive as that very
// process or not (`alive`). A process is added when it is first published,
// alive or already gone: its span starts at its own start (`started`, or
// the publisher's `since` when that is not known). Its span is extended to
// now while it is alive as itself; the first look that finds it gone, or
// another process published instead, ends it. The program name is the
// intent's for the process's generation, taken as soon as the intent names
// that generation.
function observe(st, tag, alive, since, started, intent, now) {
	let out = [];
	for (let e in ((type(st.engines) == 'array') ? st.engines : []))
		if (type(e) == 'object' && type(e.pid) == 'int' && type(span_end(e)) == 'int' &&
		    now - span_end(e) <= AUTH_WINDOW_S)
			push(out, e);
	let found = false;
	for (let e in out) {
		let mine = tag != null && same_id(e, tag);
		if (mine) {
			found = true;
			if (e.prog == null)
				e.prog = prog_of(intent, tag.gen);
		}
		if (type(e.end) == 'int')
			continue;
		if (mine && alive)
			e.last = now;
		else
			e.end = now;
	}
	if (tag != null && !found) {
		let first = (type(started) == 'int' && started <= now) ? started
			: (type(since) == 'int' && since <= now) ? since : now;
		let e = { pid: tag.pid, start: tag.start, boot: tag.boot, gen: tag.gen, prog: prog_of(intent, tag.gen),
			first: first, last: now };
		if (!alive)
			e.end = now;
		push(out, e);
	}
	st.engines = out;
}

// The engine processes other instances than `name` record at wall time
// `now`: the one each publishes, and those of each recovery state.
function others_of(ps, name, now) {
	let out = [];
	let insts = (type(ps) == 'object' && type(ps.instances) == 'object') ? ps.instances : {};
	let names = {};
	for (let o, i in insts) {
		if (o == name || !_common.validate_instance(o))
			continue;
		names[o] = true;
		let tag = P.tag_of((type(i) == 'object') ? i.engine : null);
		if (tag != null)
			push(out, { pid: tag.pid, first: io.started(tag), end: now });
	}
	let dir = own_path('');
	for (let f in ((dir != null) ? (lsdir(dir) || []) : [])) {
		let m = match(f, /^burrow_recover_(.+)\.json$/);
		if (m && m[1] != name && _common.validate_instance(m[1]))
			names[m[1]] = true;
	}
	for (let o in keys(names)) {
		let os = load_own(state_path(o)) || {};
		for (let e in ((type(os.engines) == 'array') ? os.engines : []))
			if (type(e) == 'object' && type(e.pid) == 'int')
				push(out, { pid: e.pid, first: (type(e.first) == 'int') ? e.first : null,
					end: (type(span_end(e)) == 'int') ? span_end(e) : null });
	}
	return out;
}

function save(name, st) {
	let path = state_path(name);
	return (path != null && _common.atomic_write(path, sprintf('%J', st), 0o600)) ? true : false;
}

// The wait after `n` failed renewals.
function renew_wait(n) {
	let wait = RENEW_RETRY_FIRST_MS;
	for (let i = 1; i < n && wait < RENEW_RETRY_MOST_MS; i++)
		wait *= 2;
	return (wait > RENEW_RETRY_MOST_MS) ? RENEW_RETRY_MOST_MS : wait;
}

function why_of(r) {
	if (type(r) != 'object')
		return 'no answer';
	if (type(r.error) == 'object' && type(r.error.message) == 'string')
		return r.error.message;
	if (type(r.error) == 'string')
		return r.error;
	return (type(r.why) == 'string') ? r.why : 'no reason given';
}

// One recovery step of process instance `name` (under its lock). Every
// step that acts (a signal, a renewal, a rung of the ladder) is stored
// before it is taken; when it cannot be, nothing is done and the debt is
// said (once per cause).
function step(uci, name) {
	let t = io.mono_ms();
	if (type(t) != 'int')
		return { reason: null, action: null, why: 'the clock does not answer' };
	let now = io.now();
	let st = state(name) || {};
	// Said once per cause: neither the mark beside the state nor this
	// process's memory (the daemon's, carried from job to job) has it.
	let debt = function(reason, cause) {
		let mark = debt_path(name);
		if (said[name] !== cause && (mark == null || _common.read_own(mark) !== cause)) {
			io.log(sprintf('%s: recovery (%s): %s; nothing done', name, reason || 'state', cause));
			if (mark != null)
				_common.atomic_write(mark, cause, 0o600);
		}
		said[name] = cause;
		return { reason: reason, action: null, debt: cause };
	};
	const UNSTORED = 'the recovery state cannot be stored (' + (state_path(name) || 'no private directory') + ')';
	let out = function(reason, action) {
		if (!save(name, st))
			return debt(reason, UNSTORED);
		if (debt_path(name) != null)
			unlink(debt_path(name));
		delete said[name];
		if (action != null)
			io.log(sprintf('%s: recovery (%s): %s', name, reason, action));
		return { reason: reason, action: action };
	};
	// Credentials answered by a rung or a renewal sent with stored record
	// `prev`, stored: true, or why not.
	let store = function(r, prev) {
		if (type(r.registration) != 'object')
			return 'the provider answered no registration';
		let w = io.record(uci, name, r.registration, prev);
		return (w === true) ? true : (type(w) == 'string') ? w : 'the registration could not be stored';
	};
	// After new credentials are stored: the backoff lifted and the instance
	// reconciled; what of that failed, as a suffix.
	let installed = function() {
		let more = '';
		if (io.lift_backoff(name) !== true)
			more += '; the backoff could not be lifted';
		let rc = io.reconcile(name);
		if (type(rc) != 'object' || rc.ok !== true)
			more += '; the reconcile failed (' + why_of(rc) + ')';
		return more;
	};
	// A rung the provider answered `busy` (another caller is fetching the
	// account's credentials): not a failure, and the ladder not spent. What
	// it recorded is put back as it was before the ladder, and the ladder is
	// owed to the next tick: for `reason` and the generation `gen` it ran
	// for, from the rung that was busy (`rung`; for the second, `left` is the
	// key of the record the first left: a process tunnel's registration
	// holds no key or address, only its expiry and names).
	let is_busy = (r) => type(r) == 'object' && r.ok === false && type(r.error) == 'object' && r.error.code == 'busy';
	let put_off = function(before, reason, gen, rung, left) {
		for (let k, v in before)
			if (v == null)
				delete st[k];
			else
				st[k] = v;
		st.ladder_owed = { reason: reason, gen: gen, rung: rung };
		if (left != null)
			st.ladder_owed.left = left;
		return { action: 'the account\'s credentials are being fetched by another caller: the credential ladder is ' +
			'looked at again the next tick' };
	};
	// The credential ladder, at mono time `t`, for `reason` and generation
	// `gen`: { action, debt? }. Nothing for an instance with no stored
	// registration. `from`, an owed ladder whose second rung was busy, goes
	// on at that rung: the first answered the same credentials then.
	let ladder = function(reason, gen, from) {
		delete st.ladder_owed;
		let prev = io.registration(name);
		if (prev == null)
			return { action: 'the instance has no stored registration, and the recovery never makes a first one: ' +
				'nothing fetched' };
		let before = { ladder_at: st.ladder_at, rung: st.rung };
		st.ladder_at = t;
		// The record rung 1 left, as its key: rung 2 asks for a new app id
		// only while it is still the one stored.
		let left = null, rc_more = '';
		if (from != null) {
			left = from.left;
		} else {
			st.rung = 1;
			if (!save(name, st))
				return { debt: UNSTORED };
			let r = io.register(uci, name, { force: true }, prev);
			if (is_busy(r))
				return put_off(before, reason, gen, 1, null);
			if (type(r) != 'object' || r.ok !== true)
				return { action: 'the forced credential fetch failed (' + why_of(r) + '); the credentials in use stay' };
			let s1 = store(r, prev);
			if (s1 !== true)
				return { action: 'the forced credential fetch answered, but ' + s1 + '; the credentials in use stay' };
			if (r.changed !== false)
				return { action: 'new credentials fetched' + installed() };
			let l1 = io.registration(name);
			left = (l1 != null) ? record_key(l1) : null;
			let rc = io.reconcile(name);
			rc_more = (type(rc) == 'object' && rc.ok === true) ? '' : '; the reconcile failed (' + why_of(rc) + ')';
		}
		let wall = io.now();
		let lg = io.logread();
		if (lg == null)
			return { action: 'the credentials did not change, and the system log could not be read: nothing is decided ' +
				'on a new app id' + rc_more };
		// Whose engines the log's lines may be is not known from a state
		// that is unknown: nothing is decided on it.
		let ps_now = io.pubstate();
		if (ps_now == null)
			return { action: 'the credentials did not change, and the publication\'s state cannot be read: nothing is ' +
				'decided on a new app id' + rc_more };
		if (!auth_evidence(lg, st.engines || [], wall, others_of(ps_now, name, wall)))
			return { action: 'the credentials did not change and the engine shows no authorization failure: the endpoint ' +
				'does not get through, which only a change of server helps' + rc_more };
		prev = io.registration(name);
		if (prev == null)
			return { action: 'the engine is refused authorization, but the instance no longer has a stored registration: ' +
				'no new app id asked for' + rc_more };
		// Another operation stored a registration meanwhile (the provider
		// call is outside the instance lock): the evidence is about the
		// credentials of before, and that operation's record stays.
		if (record_key(prev) !== left)
			return { action: 'the engine is refused authorization, but another operation stored a registration since the ' +
				'forced fetch: no new app id asked for' + rc_more };
		st.rung = 2;
		if (!save(name, st))
			return { debt: UNSTORED };
		let r2 = io.register(uci, name, { force: true, new_app_id: true }, prev);
		if (is_busy(r2))
			return put_off(before, reason, gen, 2, left);
		if (type(r2) != 'object' || r2.ok !== true)
			return { action: 'the engine is refused authorization; a new app id was asked for and refused (' +
				why_of(r2) + ')' };
		let s2 = store(r2, prev);
		if (s2 !== true)
			return { action: 'the engine is refused authorization; credentials of a new app id answered, but ' + s2 };
		return { action: 'the engine was refused authorization: credentials of a new app id fetched' + installed() };
	};
	let rung_out = function(reason, prefix, l) {
		if (l.action == null)
			return debt(reason, l.debt);
		return out(reason, prefix + l.action);
	};
	// The in-place cycle failed (an episode after its ladder): said, and a
	// change of server asked of the tick, once the state is stored.
	let server_change = function(text) {
		let r = out('dead_path', text);
		if (r.debt == null)
			r.server_change = true;
		return r;
	};

	// 1. The registration.
	let R = require('burrow.registration');
	// Due by its own times: expired or due (an expired one is due as well,
	// refresh_at never lying after the expiry; the reason tells them apart).
	let own_due = (x, at) => x != null && (R.expired(x, at) || R.due(x, at));
	let rec = io.registration(name);
	let by_own = own_due(rec, now);
	// Otherwise stored after the present time: the clock was set back since,
	// and the record's times, of the clock before, could put its renewal
	// past the real expiry.
	let by_clock = !by_own && rec != null && type(rec.registered_at) == 'int' && now < rec.registered_at;
	let waiting = (at) => type(at) == 'int' && t < at;
	// Each trigger has a ladder of its own (5 min, doubling, at most 1 h, on
	// the monotonic clock): a record due by its own times waits only after a
	// failed or still-due renewal (renew_at), never for the clock; the clock
	// set back waits after a renewal it caused that brought no later expiry
	// (clock_at), so a clock that keeps going back is answered on that
	// ladder, not every tick. While a renewal waits the rest goes on: the
	// credentials in use are still the ones the engine has.
	if ((by_own && !waiting(st.renew_at)) || (by_clock && !waiting(st.clock_at))) {
		let reason = R.expired(rec, now) ? 'registration_expired' : 'registration_due';
		let fk = by_own ? 'renew_fails' : 'clock_fails', ak = by_own ? 'renew_at' : 'clock_at';
		// Stored first as failed, in case it does not come back.
		let before = { [fk]: st[fk], [ak]: st[ak] };
		st[fk] = ((type(st[fk]) == 'int') ? st[fk] : 0) + 1;
		let wait = renew_wait(st[fk]);
		st[ak] = t + wait;
		if (!save(name, st))
			return debt(reason, UNSTORED);
		let r = io.register(uci, name, {}, rec);
		if (is_busy(r)) {
			for (let k, v in before)
				if (v == null)
					delete st[k];
				else
					st[k] = v;
			return out(reason, 'the account\'s credentials are being fetched by another caller; looked at again the next tick');
		}
		if (type(r) == 'object' && r.ok === true) {
			let s1 = store(r, rec);
			if (s1 === true) {
				let nr = io.registration(name);
				let rc = io.reconcile(name);
				let more = (type(rc) == 'object' && rc.ok === true) ? '' : '; the reconcile failed (' + why_of(rc) + ')';
				if (by_own) {
					// A renewal whose record is still due (the provider had
					// no later time to give) is stored and installed, but it
					// is not done: the wait stays, so it is asked again on
					// the ladder, never every tick.
					if (own_due(nr, io.now()))
						return out(reason, sprintf('renewed, but the registration is still due; tried again in %d s%s',
							wait / 1000, more));
					delete st.renew_at;
					delete st.renew_fails;
					return out(reason, 'renewed' + more);
				}
				// A stored record that is not due ends the wait of an
				// earlier failed or still-due renewal too: that renewal is
				// done, and its wait would hold back the new record's own
				// refresh and expiry.
				if (!own_due(nr, io.now())) {
					delete st.renew_at;
					delete st.renew_fails;
				}
				// For the clock, only a later expiry (a new pair, not a
				// rebased time) ends that wait.
				let later = nr != null && type(nr.registration) == 'object' && type(rec.registration) == 'object' &&
					type(nr.registration.expires_at) == 'int' && type(rec.registration.expires_at) == 'int' &&
					nr.registration.expires_at > rec.registration.expires_at;
				if (!later)
					return out(reason, sprintf('renewed after the clock was set back, with no later expiry; the clock ' +
						'set back again is answered in %d s at the earliest%s', wait / 1000, more));
				delete st.clock_at;
				delete st.clock_fails;
				return out(reason, 'renewed' + more);
			}
			return out(reason, sprintf('the renewal answered, but %s; the credentials in use stay, tried again in %d s',
				s1, wait / 1000));
		}
		return out(reason, sprintf('the renewal failed (%s); the credentials in use stay, tried again in %d s', why_of(r),
			wait / 1000));
	}

	// What runs, and what is intended, from states that can be read: on
	// one that is unknown nothing is acted on.
	let ps = io.pubstate();
	if (ps == null)
		return { action: 'the publication\'s state cannot be read: nothing is acted on' };
	let inst = (type(ps.instances) == 'object' && type(ps.instances[name]) == 'object') ? ps.instances[name] : {};
	let iface = _common.validate_interface(inst.tun);
	let intent = iface ? io.intent(iface) : {};
	if (intent == null)
		return { action: 'the intent of ' + iface + ' cannot be read: nothing is acted on' };
	// The generation intended to run, if any: nothing else is acted on.
	let run_gen = (intent.run === true && E.is_gen(intent.gen)) ? intent.gen : null;
	// For a give-up and for exits, also the generation the reconcile holds
	// out for the backoff (its intent names it): it is still the one
	// intended. A backed-off intent that names none (the credentials were
	// cleared, or the provider went, during the backoff: no generation can
	// run when it ends) holds nothing out: its give-up is dropped without a
	// word and no ladder runs; the instance's status says why it is down.
	let held_gen = (intent.run === false && intent.reason === require('burrow.reconcile').BACKED_OFF &&
		E.is_gen(intent.gen)) ? intent.gen : null;
	let down_gen = (run_gen != null) ? run_gen : held_gen;
	let tag = P.tag_of(inst.engine);
	let id = (tag != null) ? io.identity(tag.pid) : null;
	let alive = tag != null && type(id) == 'object' && id.start === tag.start && id.boot === tag.boot;
	observe(st, tag, alive, (tag != null) ? inst.engine.since : null, (tag != null) ? io.started(tag) : null, intent, now);

	// 2. procd gave up, or fast exits, of the generation intended to run
	// (backed off included). A give-up is taken once; one of another
	// generation (or with none said), or while nothing is to run, is
	// obsolete and dropped. Taken also after a disable that no job saw: the
	// daemon makes no job for a disabled instance, so one disabled and
	// enabled again within the backoff still has its give-up (one forced
	// fetch), which a look while disabled would have dropped.
	let gave_up = false;
	if (type(inst.gave_up_at) == 'int' && inst.gave_up_at !== st.down_seen) {
		st.down_seen = inst.gave_up_at;
		gave_up = down_gen != null && inst.gave_up_gen === down_gen;
	}
	// The restarts the recovery itself caused (st.own: the times of its
	// TERM or KILL whose new process has not been counted yet) are not
	// exits; one whose new process never came is forgotten after
	// RESTART_MOST_MS.
	let own = filter((type(st.own) == 'array') ? st.own : [], (x) => type(x) == 'int' && t - x < RESTART_MOST_MS);
	let restarts = (tag != null && type(inst.engine.restarts) == 'int') ? inst.engine.restarts : null;
	if (restarts != null && (st.exits_gen !== tag.gen || type(st.exits_seen) != 'int')) {
		st.exits_gen = tag.gen;
		st.exits_seen = restarts;
		st.exits = [];
		own = [];
	} else if (restarts != null && restarts < st.exits_seen) {
		// The same generation published afresh (stopped for a backoff, then
		// started again; or stopped and started between two looks without
		// one: a stop owed, a refused start, disabled and enabled again,
		// which is meant too): its count starts over, the exits counted
		// stay. A restart of the recovery's own still expected belonged to
		// the old count and cannot show in the new one: forgotten, so the
		// fresh engine's next exit counts.
		st.exits_seen = restarts;
		own = [];
	} else if (restarts != null && restarts > st.exits_seen) {
		if (type(st.exits) != 'array')
			st.exits = [];
		for (let i = st.exits_seen; i < restarts; i++) {
			if (length(own))
				shift(own);
			else
				push(st.exits, t);
		}
		st.exits_seen = restarts;
	}
	st.own = own;
	st.exits = filter((type(st.exits) == 'array') ? st.exits : [], (x) => type(x) == 'int' && t - x < FAST_WINDOW_MS);
	if (st.exits_gen !== down_gen)
		st.exits = [];
	let fast = length(st.exits) >= FAST_EXITS;
	if (gave_up || fast) {
		if (fast)
			st.exits = [];
		delete st.episode;
		let what = gave_up ? 'procd gave up on the engine' : 'the engine keeps exiting';
		if (type(st.ladder_at) == 'int' && t - st.ladder_at < LADDER_SPACING_MS)
			return out('process_down', what + '; the credential ladder ran less than an hour ago, so the engine starts ' +
				'again after its backoff');
		return rung_out('process_down', '', ladder('process_down', down_gen));
	}
	// A ladder put off by a busy provider runs now, from the rung that was
	// busy, while the generation it was for is still the one intended and
	// no ladder ran within the hour since; else it is dropped.
	if (st.ladder_owed != null) {
		let owed = st.ladder_owed;
		delete st.ladder_owed;
		if (type(owed) == 'object' && (owed.reason === 'process_down' || owed.reason === 'dead_path') &&
		    down_gen != null && owed.gen === down_gen &&
		    (owed.rung === 1 || (owed.rung === 2 && type(owed.left) == 'string')) &&
		    !(type(st.ladder_at) == 'int' && t - st.ladder_at < LADDER_SPACING_MS))
			return rung_out(owed.reason, '', ladder(owed.reason, down_gen, (owed.rung === 2) ? owed : null));
	}

	// 3. The path of the engine that runs, of the generation intended.
	if (run_gen == null || !alive || tag.gen !== run_gen) {
		// Nothing runs that should: the reconcile and the publisher say
		// why. An episode does not outlive its generation.
		if (type(st.episode) == 'object' && (tag == null || st.episode.gen !== tag.gen))
			delete st.episode;
		return out(null, null);
	}
	let cur = { pid: tag.pid, start: tag.start, boot: tag.boot };
	let pr = P.read_record(iface);
	if (pr != null && !P.same_tag(pr.tag, tag))
		pr = null;
	// A miss of this process after mono time `since`, or a success of it
	// after `since` and not after now.
	let missed_after = (since) => pr != null && pr.misses >= 1 && type(pr.tried_at) == 'int' && pr.tried_at > since &&
		pr.tried_at <= t;
	let answered_after = (since) => pr != null && type(pr.ok_at) == 'int' && pr.ok_at > since && pr.ok_at <= t;
	// A signal to the engine, `sig`, with the state `next` it leads to:
	// under the publication lock, only when the published engine and its
	// process are still `tag`'s, and only once `next` is stored. 'sent',
	// 'failed' (sent, not delivered), 'changed' (not sent: another process
	// or another publication), 'busy' (the lock could not be had),
	// 'unstored'.
	let signal = function(sig, next) {
		let l = io.locked(function() {
			// Unknown: the engine published is not known to be `tag`'s.
			let ps2 = io.pubstate();
			if (ps2 == null)
				return 'changed';
			let i2 = (type(ps2.instances) == 'object' && type(ps2.instances[name]) == 'object') ? ps2.instances[name] : {};
			if (!P.same_tag(P.tag_of(i2.engine), tag))
				return 'changed';
			let id2 = io.identity(tag.pid);
			if (type(id2) != 'object' || id2.start !== tag.start || id2.boot !== tag.boot)
				return 'changed';
			if (!save(name, next))
				return 'unstored';
			return io.kill(tag.pid, sig) ? 'sent' : 'failed';
		});
		return (type(l) == 'object' && l.held === true) ? l.value : 'busy';
	};
	// `next` with the restart a TERM or KILL causes counted as the
	// recovery's own.
	let restarting = (next) => ({ ...next, own: [ ...((type(next.own) == 'array') ? next.own : []), t ] });
	// `then(res)`, when given, answers once the signal went out;
	// `undelivered`, when given, is the text for a signal sent but not
	// delivered (else `text` with that said).
	let signalled = function(sig, next, text, then, undelivered) {
		let res = signal(sig, next);
		if (res == 'unstored')
			return debt('dead_path', UNSTORED);
		if (res == 'changed' || res == 'busy')
			return out(null, null);
		st = next;
		if (res != 'sent') {
			// Not delivered: no restart of its own to expect.
			if (type(st.own) == 'array' && (sig == 'TERM' || sig == 'KILL'))
				st.own = slice(st.own, 0, -1);
			text = (undelivered != null) ? undelivered : text + ' (the signal could not be delivered)';
		}
		return then ? then(text) : out('dead_path', text);
	};

	let ep = (type(st.episode) == 'object' && st.episode.gen === tag.gen && type(st.episode.id) == 'object')
		? st.episode : null;
	if (ep != null && !same_id(ep.id, cur)) {
		if (type(ep.restart_at) == 'int' && ep.child == null) {
			// The process procd started after the episode's restart.
			ep.child = cur;
		} else if (!(ep.child != null && same_id(ep.child, cur))) {
			// A replacement the episode did not cause: observed afresh.
			delete st.episode;
			ep = null;
		}
	}
	if (ep == null) {
		delete st.episode;
		// An answer through the tunnel since the ladder ran: its cycle is
		// over, the next one starts in place.
		if (st.cycle_done === true && pr != null && type(pr.ok_at) == 'int' && type(st.ladder_at) == 'int' &&
		    pr.ok_at > st.ladder_at && pr.ok_at <= t)
			delete st.cycle_done;
		if (pr == null || pr.misses < DEAD_MISSES)
			return out(null, null);
		return signalled('HUP', { ...st, episode: { gen: tag.gen, id: cur, began: t, hup_at: t } },
			sprintf('the probe missed %d times: SIGHUP to the engine (pid %d)', pr.misses, tag.pid));
	}
	if (answered_after(ep.began)) {
		delete st.episode;
		st.failed = 0;
		delete st.cycle_done;
		return out('dead_path', 'the engine answers through its tunnel again');
	}
	if (type(ep.restart_at) != 'int') {
		// The restart needs a miss of the episode's own process after the
		// SIGHUP: anything else is no result yet.
		if (t - ep.hup_at < HUP_WAIT_MS || !missed_after(ep.hup_at))
			return out('dead_path', null);
		return signalled('TERM', restarting({ ...st, episode: { ...ep, restart_at: t } }),
			sprintf('still no answer 60 s after the SIGHUP: the engine (pid %d) is restarted', tag.pid));
	}
	let since = t - ep.restart_at;
	if (ep.child == null && same_id(ep.id, cur)) {
		// The TERM did not end the process: after KILL_AFTER_MS, a KILL
		// (under the lock, the process re-inspected), and the episode has
		// failed: the path is still dead.
		if (since < KILL_AFTER_MS)
			return out('dead_path', null);
		// The TERM's restart never came: the KILL's is the one to expect.
		let next = restarting({ ...st, own: filter((type(st.own) == 'array') ? st.own : [], (x) => x !== ep.restart_at) });
		delete next.episode;
		next.failed = ((type(next.failed) == 'int') ? next.failed : 0) + 1;
		let change_due = next.cycle_done === true;
		let ladder_due = !change_due && next.failed >= LADDER_EPISODES;
		let n = next.failed;
		if (change_due || ladder_due)
			next.failed = 0;
		delete next.cycle_done;
		if (ladder_due)
			next.cycle_done = true;
		return signalled('KILL', next, sprintf('the engine (pid %d) did not end on its TERM: killed; episode %d failed',
			tag.pid, n), function(text) {
			if (change_due)
				return server_change(text + '; ' + CYCLE_FAILED);
			if (!ladder_due)
				return out('dead_path', text);
			return rung_out('dead_path', text + '; ', ladder('dead_path', down_gen));
		}, sprintf('the engine (pid %d) did not end on its TERM, and its KILL could not be delivered (it may have ' +
			'ended by itself just then); episode %d failed', tag.pid, n));
	}
	if (ep.child == null || !missed_after(ep.restart_at) || since < RESTART_WAIT_MS) {
		if (since < RESTART_MOST_MS)
			return out('dead_path', null);
		delete st.episode;
		return out('dead_path', 'no answer or miss of the restarted engine within 120 s: the episode ends, not counted');
	}
	delete st.episode;
	st.failed = ((type(st.failed) == 'int') ? st.failed : 0) + 1;
	if (st.cycle_done === true) {
		st.failed = 0;
		delete st.cycle_done;
		return server_change('still no answer after the restart; ' + CYCLE_FAILED);
	}
	if (st.failed < LADDER_EPISODES)
		return out('dead_path', sprintf('still no answer after the restart: episode %d failed', st.failed));
	st.failed = 0;
	st.cycle_done = true;
	return rung_out('dead_path', sprintf('still no answer after the restart: episode %d failed; ', LADDER_EPISODES),
		ladder('dead_path', down_gen));
}

// One recovery step of process instance `name`: { reason, action } (both
// null when there is nothing to recover), or null when another recovery of
// it runs, its files cannot be had (the private directory), or it is not a
// process instance.
function tick(name, uci) {
	uci = uci || cursor();
	if (!_common.validate_instance(name) || !require('burrow.tunnel').is_process(uci, name))
		return null;
	let lp = lock_path(name);
	let lock = (lp != null) ? _common.acquire_owned_lock(lp) : null;
	if (!lock)
		return null;
	return _common.holding(lock, () => step(uci, name));
}

// In the daemon, what a job's recovery of instance `name` answered
// (`res`, its tick's): the debt it said, or none, is kept in the daemon's
// memory, so the next job (forked from it) does not say it again.
function note(name, res) {
	if (!_common.validate_instance(name) || type(res) != 'object')
		return;
	if (type(res.debt) == 'string')
		said[name] = res.debt;
	else
		delete said[name];
}

// Forgets instance `name`'s recovery state (an explicit action of the
// user, a deleted instance).
function reset(name) {
	if (_common.validate_instance(name)) {
		for (let p in [ state_path(name), debt_path(name) ])
			if (p != null)
				unlink(p);
		delete said[name];
	}
}

return { io, tick, state, reset, note, auth_evidence, line_time, observe, KILL_AFTER_MS, DEAD_MISSES, HUP_WAIT_MS, RESTART_WAIT_MS,
	RESTART_MOST_MS, LADDER_EPISODES, LADDER_SPACING_MS, FAST_EXITS, FAST_WINDOW_MS, AUTH_WINDOW_S,
	RENEW_RETRY_FIRST_MS, RENEW_RETRY_MOST_MS, SIGNAL_LOCK_WAIT_MS, LOGREAD_MOST_MS };
