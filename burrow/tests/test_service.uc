#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Behavioural tests for burrow.service — the pure scheduling decisions the
// procd daemon makes on every tick. These functions have no I/O, so the only
// thing standing between a wrong inequality and a router that rotates every
// tick (or never) is this file. The global `RPCD` comes from run.sh.
//
// Constants asserted against (burrow.common): WATCHDOG_GRACE=60,
// WATCHDOG_COOLDOWN_BASE=120, WATCHDOG_COOLDOWN_MAX=900.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { writefile, unlink, readfile, popen } from 'fs';
const _cmn = require('burrow.common');
const _rotate = require('burrow.rotate');
// Runtime scratch dir of THIS run (see tests/run.sh); never the shared /tmp.
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';

const _service = require('burrow.service');
const should_refresh = _service.should_refresh,
      should_rotate = _service.should_rotate,
      next_rotation = _service.next_rotation,
      should_recover = _service.should_recover,
      watchdog_update = _service.watchdog_update,
      watchdog_result_update = _service.watchdog_result_update,
      should_renew_registration = _service.should_renew_registration;

let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }
function eq(l, g, w) {
	let gs = sprintf('%J', g), ws = sprintf('%J', w);
	ok(l, gs == ws);
	if (gs != ws)
		printf('       got:  %s\n       want: %s\n', gs, ws);
}

// 1. cache refresh cadence. The first tick after a start is special: the
//    daemon's own memory is empty then, and procd restarts it on every
//    configuration change. An empty memory must not read as "the interval
//    already elapsed", or every save would re-download every provider's list:
//    the list's own timestamp says when it was built. These checks run on the
//    real clock, because a clock near 0 hides exactly that mistake (now - 0 is
//    small there and huge on a router).
const _cache = require('burrow.cache');
const cache_refreshed_at = _service.cache_refreshed_at,
      cache_refresh_due = _service.cache_refresh_due;
{
	let s = { cache_refresh_interval: 21600 };
	let NOW = time();

	ok('refresh after the interval', should_refresh(s, NOW - 21600, NOW) == true);
	ok('no refresh before it', should_refresh(s, NOW - 21599, NOW) == false);
	ok('with no refresh known, the first tick refreshes', should_refresh(s, 0, NOW) == true);

	// The list's own timestamp.
	eq('a list built an hour ago was refreshed then', cache_refreshed_at({ cached_at_epoch: NOW - 3600 }, NOW),
		NOW - 3600);
	eq('a missing or unreadable list counts as never refreshed', cache_refreshed_at(null, NOW), 0);
	eq('so does one with no timestamp', cache_refreshed_at({ countries: [] }, NOW), 0);
	eq('or a timestamp that is no number', cache_refreshed_at({ cached_at_epoch: '' + (NOW - 60) }, NOW), 0);
	eq('or one ahead of the clock', cache_refreshed_at({ cached_at_epoch: NOW + 60 }, NOW), 0);

	// The daemon's decision across a restart: `seen` starts empty.
	let reads = 0;
	let doc = { cached_at_epoch: NOW - 3600 };
	let read = function() { reads++; return doc; };
	let seen = {};
	ok('a restart with a list built an hour ago does not refresh it', cache_refresh_due(seen, 'p', s, NOW, read) == false);
	ok('nor on the next ticks', cache_refresh_due(seen, 'p', s, NOW + 30, read) == false &&
		cache_refresh_due(seen, 'p', s, NOW - 3600 + 21599, read) == false);
	ok('the list is read once, when the provider is first seen', reads == 1);
	ok('it refreshes when the interval since the list was built has passed',
		cache_refresh_due(seen, 'p', s, NOW - 3600 + 21600, read) == true);
	ok('and then again only after another interval', cache_refresh_due(seen, 'p', s, NOW - 3600 + 21630, read) == false &&
		cache_refresh_due(seen, 'p', s, NOW - 3600 + 43200, read) == true);

	for (let c in [ [ 'older than the interval', { cached_at_epoch: NOW - 21600 } ], [ 'missing', null ],
	                [ 'without a timestamp', { countries: [] } ], [ 'dated in the future', { cached_at_epoch: NOW + 3600 } ] ]) {
		let fresh = {};
		ok(sprintf('a restart with a list %s refreshes it at once', c[0]),
			cache_refresh_due(fresh, 'p', s, NOW, function() { return c[1]; }) == true);
	}
	let two = {};
	cache_refresh_due(two, 'a', s, NOW, function() { return { cached_at_epoch: NOW - 60 }; });
	ok('each provider has its own clock', cache_refresh_due(two, 'b', s, NOW, function() { return null; }) == true &&
		cache_refresh_due(two, 'a', s, NOW + 30, function() { return null; }) == false);

	// The clock's edges. Before NTP a router's clock is near zero: below the
	// interval, `now - 0` looks recent, yet nothing is known. A clock that was
	// ahead and is set back leaves a remembered time in the future. A forward
	// jump makes every remembered time old.
	let early = s.cache_refresh_interval - 1;
	ok('an early clock below the interval with nothing known still refreshes', should_refresh(s, 0, early) == true);
	ok('an early clock with a missing list refreshes at once', cache_refresh_due({}, 'p', s, early,
		function() { return null; }) == true);
	ok('and with a list from a clock that was later', cache_refresh_due({}, 'p', s, early,
		function() { return { cached_at_epoch: NOW - 60 }; }) == true);
	ok('a refresh in this very second is not repeated', should_refresh(s, NOW, NOW) == false);
	let ahead = { p: NOW + 30 * 86400 };
	ok('a refresh remembered 30 days ahead, the clock since set back: refreshed on the next tick',
		cache_refresh_due(ahead, 'p', s, NOW, read) == true);
	ok('and from then on the corrected clock counts', ahead.p == NOW && cache_refresh_due(ahead, 'p', s, NOW + 30, read) == false);
	ok('a remembered time just one second ahead is stale too', should_refresh(s, NOW + 1, NOW) == true);
	let jump = { p: early - 60 };
	ok('a forward jump of the clock (NTP after an early boot) makes the last refresh old',
		cache_refresh_due(jump, 'p', s, NOW, read) == true && jump.p == NOW);

	// Through the real cache file and its reader.
	let path = RUN + '/burrow_servers_refreshtest.json';
	let file = function(text) {
		writefile(path, text);
		return cache_refresh_due({}, 'refreshtest', s, NOW, function() { return _cache.cache_head(path); });
	};
	// The list's header line, as burrow.cachefile writes it: all the daemon
	// reads of a list is that one line.
	let cache = function(at) {
		return sprintf('%J', { schema_version: _cmn.CACHE_SCHEMA_VERSION, cached_at_epoch: at }) + '\n';
	};
	ok('a list file built an hour ago: no refresh after a restart', file(cache(NOW - 3600)) == false);
	ok('one older than the interval: refresh', file(cache(NOW - 21601)) == true);
	ok('one that is not JSON: refresh', file('{"countries": [') == true);
	ok('one of another schema: refresh', file(sprintf('%J', { schema_version: -1,
		cached_at_epoch: NOW - 60 }) + '\n') == true);
	ok('one in the whole-document format of schema 2: refresh', file(sprintf('%J', { schema_version: 2,
		countries: [], cached_at_epoch: NOW - 60 })) == true);
	ok('one dated in the future: refresh', file(cache(NOW + 3600)) == true);
	unlink(path);
	ok('no file at all: refresh', cache_refresh_due({}, 'refreshtest', s, NOW,
		function() { return _cache.cache_head(path); }) == true);

	// The daemon decides with exactly this, per provider and from the list
	// file. It is not run here (its event loop is not modelled; see
	// compile-mocks/uloop.uc), so its source is held to it.
	let daemon = readfile(replace(sourcepath(), /\/[^\/]+$/, '') + '/../files/usr/bin/burrow-service') || '';
	ok('the daemon decides the refreshes with due_lists, per list in use, seeded from each list\'s header',
		index(daemon, 'let due = due_lists(last_cache, keys(lists), shared, now,\n\t\tfunction(stem) { return cache_head(cache_file_path(shared, lists[stem])); }, running(refresh_task),') >= 0 &&
		index(daemon, '_instance.lists_in_use(uci)') >= 0);
	ok('and nothing else in it starts a refresh', length(split(daemon, '_cache.refresh(')) == 2 &&
		index(daemon, 'should_refresh(') < 0 && index(daemon, 'cache_refresh_due(') < 0);
	ok('coverage attempts are remembered apart from refreshes, across ticks',
		index(daemon, 'let last_cover = {};') >= 0 && index(daemon, '}, last_cover);') >= 0);
	// The upkeep task is a child process: what it would remember is lost
	// when it exits, so the daemon decides the plan reads and records them.
	ok('plan reads are decided and recorded by the daemon, before the task starts',
		index(daemon, 'tier_read_due(_common.account_tier(id), tier_tried[id], now, shared.cache_refresh_interval)') >= 0 &&
		index(daemon, 'if (tier)\n\t\t\t\ttier_tried[id] = now;') >= 0 && index(daemon, 'if (u.tier)\n\t\t\t\t\t\t_account.read_tier(') >= 0 &&
		length(split(daemon, 'read_tier(')) == 2);
	ok('it keeps one refresh worker and one upkeep worker, each started only when the last one ended',
		length(split(daemon, 'refresh_task = run_task(')) == 2 &&
		length(split(daemon, 'maintain_task = run_task(')) == 2 &&
		length(split(daemon, "'maintain'")) == 2 &&
		index(daemon, 'if (!running(maintain_task))') >= 0);
	// What a task child starts with depends on the ucode: before upstream
	// 38f21be its standard error is closed (the first file it opens takes
	// its place), since then it is /dev/null; and before upstream af8a383 a
	// task without an input callback leaves a descriptor of the daemon open
	// for good. Every job therefore goes through run_task.
	// What the process tunnels' jobs are is burrow.reconcile tick_jobs'
	// (its rows run them, in test_publish and test_reconcile); the daemon
	// releases dead address reservations and runs each job as a task,
	// through burrow.reconcile start_jobs (one per key at a time, its rows
	// in test_reconcile), the tasks kept from tick to tick.
	ok('the tick releases dead address reservations and runs each of the process tunnels\' jobs as a task',
		index(daemon, '\t_alloc.reap();\n') >= 0 &&
		index(daemon, '\t_reconcile.start_jobs(_reconcile.tick_jobs(uci), process_jobs, run_task, running);\n') >= 0 &&
		index(daemon, '\nlet process_jobs = {};\n') >= 0);
	// The renewal, the rotation and the watchdog below are WireGuard's: a
	// process instance is reconciled, probed and recovered by its jobs,
	// and never renewed, rotated or recovered as a WireGuard peer.
	let skip_at = index(daemon, '\t\tif (require(\'burrow.tunnel\').is_process(uci, inst))\n\t\t\tcontinue;\n');
	ok('the WireGuard renewal, rotation and watchdog skip a process instance, before all three',
		skip_at > 0 && skip_at < index(daemon, 'should_renew_registration(rec, now)') &&
		skip_at < index(daemon, 'should_rotate(s, last, now, hm)') && skip_at < index(daemon, 'should_recover(s, state,'));
	ok('and the daemon ticks at the common tick interval', index(daemon, 'uloop.interval(_common.TICK_MS, tick);') >= 0 &&
		require('burrow.common').TICK_MS == 30000);
	ok('every job is started through run_task', length(split(daemon, 'uloop.task(')) == 2 &&
		length(split(daemon, 'run_task(')) == 8 && length(split(daemon, ', run_task, ')) == 2);
	ok('which sends the child\'s log where the daemon\'s goes before the job runs, with an input callback',
		index(daemon, 'let t = uloop.task(function() {\n\t\t// The child shares the daemon\'s open lock files: closed here, so a\n' +
			'\t\t// lock the daemon lets go is not kept by a job, and one a job takes\n\t\t// is its own.\n' +
			'\t\t_common.drop_inherited_locks();\n\t\t_common.log_to(DAEMON_STDERR, DAEMON_STDOUT);\n\t\treturn fn();\n' +
			'\t}, done, function() { return null; });') >= 0 &&
		index(daemon, "const DAEMON_PID = split(_common.lock_owner() || '', ' ')[0];") >= 0 &&
		index(daemon, "const DAEMON_STDERR = sprintf('/proc/%s/fd/2', DAEMON_PID);") >= 0 &&
		index(daemon, "const DAEMON_STDOUT = sprintf('/proc/%s/fd/1', DAEMON_PID);") >= 0);

	// The child's first steps, with standard error closed and on /dev/null.
	// Started this way, an interpreter that keeps its sources open (before
	// upstream 1dd1f88) may give descriptor 2 to one of them before the job
	// runs, unlike a forked task child; so stray lines are not asserted here,
	// only that the log arrives and that the job's file stays its own.
	for (let start in [ [ 'closed', '2>&-' ], [ 'on /dev/null', '2>/dev/null' ] ]) {
		let logf = RUN + '/task-log', file = RUN + '/task-file';
		// What the log already holds stays: it is appended to, never
		// replaced (a file there, where the daemon's is a pipe).
		writefile(logf, 'an earlier line\n');
		unlink(file);
		let p = popen(sprintf("%s %s -D log=%s -D file=%s -S %s %s", getenv('UCODE') || 'ucode',
			getenv('PVT_UCODE_L') || '', logf, file, getenv('PVT_HELPERS') + '/task-stderr.uc', start[1]), 'r');
		let out = p ? p.read('all') : '';
		if (p)
			p.close();
		let logged = readfile(logf) || '';
		ok(sprintf('a task child with standard error %s: the log is opened', start[0]), index(out, 'log_to true') >= 0);
		ok(sprintf('the file it writes holds only what it wrote (%s)', start[0]), readfile(file) == '{"state":"ok"}\n');
		ok(sprintf('and its log line reaches the log (%s)', start[0]), index(logged, 'burrow: a line of the job\n') >= 0);
		ok(sprintf('after what the log held before (%s)', start[0]),
			substr(logged, 0, length('an earlier line\n')) == 'an earlier line\n');
		ok(sprintf('so does a provider\'s (%s)', start[0]), index(logged, 'burrow: taskprov: a line of a provider\n') >= 0);
	}
	// A line that is only information goes where the child was told to send
	// those (the daemon's standard output, which procd logs at info level),
	// and an error where errors go.
	{
		let errf = RUN + '/task-err', infof = RUN + '/task-info', prog = RUN + '/task-info.uc';
		writefile(errf, '');
		writefile(infof, '');
		writefile(prog, "const C = require('burrow.common');\n" +
			sprintf("C.log_to(%J, %J);\n", errf, infof) +
			"C.info_write('burrow: retried\\n');\nC.log_write('burrow: failed\\n');\n");
		system(sprintf("%s %s -S %s", getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', prog));
		ok('a task child\'s information goes to the daemon\'s standard output, its errors to standard error',
			readfile(infof) == 'burrow: retried\n' && readfile(errf) == 'burrow: failed\n',
			sprintf('%J', [ readfile(infof), readfile(errf) ]));
		unlink(errf);
		unlink(infof);
		unlink(prog);
	}

	// Nowhere to send it: the log goes nowhere, but still takes standard
	// error's place, so no file the job opens can.
	{
		let file = RUN + '/task-file';
		unlink(file);
		let p = popen(sprintf("%s %s -D log=%s -D file=%s -S %s 2>&-", getenv('UCODE') || 'ucode',
			getenv('PVT_UCODE_L') || '', RUN + '/no-such-dir/log', file, getenv('PVT_HELPERS') + '/task-stderr.uc'), 'r');
		let out = p ? p.read('all') : '';
		if (p)
			p.close();
		ok('a log that cannot be opened is reported', index(out, 'log_to false') >= 0);
		ok('and the file the job writes still holds only what it wrote', readfile(file) == '{"state":"ok"}\n');
	}

	// due_lists: the lists due on one tick, and none beside a running worker.
	let marks = {};
	let heads = { a: { cached_at_epoch: NOW - 60 }, b: { cached_at_epoch: NOW - 99999 }, c: null };
	let read_head = function(id) { return heads[id]; };
	eq('the lists due, in order: the old and the missing one', _service.due_lists(marks, [ 'a', 'b', 'c' ], s, NOW,
		read_head, false), [ 'b', 'c' ]);
	eq('a tick with the worker still running starts none', _service.due_lists({}, [ 'a', 'b', 'c' ], s, NOW,
		read_head, true), []);
	let fresh = {};
	_service.due_lists(fresh, [ 'b' ], s, NOW, read_head, true);
	eq('and records nothing, so they are still due on the next tick',
		_service.due_lists(fresh, [ 'b' ], s, NOW, read_head, false), [ 'b' ]);
	eq('a list refreshed on this tick is not due again on the next', _service.due_lists(fresh, [ 'b' ], s, NOW + 30,
		read_head, false), []);
}

// 2. rotation trigger. Three independent gates (master switch, rotation
//    switch, pinned server) plus the mode-specific clock.
{
	let s = { enabled: true, rotation_enabled: true, fixed_server: '',
		rotation_mode: 'interval', rotation_interval: 360, rotation_time: '04:30' };

	ok('rotate after interval', should_rotate(s, 1000, 1000 + 360 * 60, '12:00') == true);
	ok('no rotate before interval', should_rotate(s, 1000, 1000 + 60, '12:00') == false);
	ok('no rotate when the instance is disabled',
		should_rotate({ ...s, enabled: false }, 0, 999999, '12:00') == false);
	ok('no rotate when rotation is off',
		should_rotate({ ...s, rotation_enabled: false }, 0, 999999, '12:00') == false);
	// A pinned server is an explicit user choice; rotating away from it would
	// silently undo the pin.
	ok('no rotate with a pinned server',
		should_rotate({ ...s, fixed_server: 'NL#85' }, 0, 999999, '12:00') == false);

	let st = { ...s, rotation_mode: 'time' };
	ok('rotate at the matching wall-clock time', should_rotate(st, 0, 999999, '04:30') == true);
	ok('no rotate at any other time', should_rotate(st, 0, 999999, '04:31') == false);
	// The daemon ticks faster than once a minute, so the matching HH:MM would
	// otherwise fire several times in the same minute. The 90-second debounce
	// is what makes a time-mode rotation happen exactly once per day.
	ok('time mode debounces repeat ticks in the same minute',
		should_rotate(st, 999999 - 30, 999999, '04:30') == false);
	ok('time mode fires again once the debounce elapsed',
		should_rotate(st, 999999 - 91, 999999, '04:30') == true);
	ok('time mode still honours the pinned server',
		should_rotate({ ...st, fixed_server: 'NL#85' }, 0, 999999, '04:30') == false);
}

// 3. next_rotation — the countdown the UI shows. It must mirror should_rotate's
//    gating exactly, otherwise the UI promises a rotation that never runs.
{
	let s = { enabled: true, rotation_enabled: true, fixed_server: '',
		rotation_mode: 'interval', rotation_interval: 360, rotation_time: '04:30' };
	let now = time();

	eq('next_run counts from the last attempt', next_rotation(s, 1000, 500), 1000 + 360 * 60);
	eq('next_run without history counts from now', next_rotation(s, 0, now), now + 360 * 60);
	// An overdue schedule (router asleep, clock jumped) must show "now", not a
	// timestamp in the past that renders as a negative countdown.
	eq('next_run overdue clamps to now', next_rotation(s, 100, 999999), 999999);
	eq('next_run null when rotation is off',
		next_rotation({ ...s, rotation_enabled: false }, 0, now), null);
	eq('next_run null when the master switch is off',
		next_rotation({ ...s, enabled: false }, 0, now), null);
	eq('next_run null with a pinned server',
		next_rotation({ ...s, fixed_server: 'NL#85' }, 0, now), null);

	let st = { ...s, rotation_mode: 'time' };
	let nr = next_rotation(st, 0, now);
	ok('time mode schedules into the future', nr > now);
	ok('time mode stays within 24h', (nr - now) <= 86400);
	let lt = localtime(nr);
	ok('time mode lands on 04:30:00', lt.hour == 4 && lt.min == 30 && lt.sec == 0);
	// Day/month/year rollover is delegated to timelocal(); prove the result is
	// still a valid future instant when "today at 04:30" has already passed.
	let noon = timelocal({ ...localtime(now), hour: 12, min: 0, sec: 0 });
	let nr2 = next_rotation(st, 0, noon);
	ok('past time-of-day rolls over to tomorrow', nr2 > noon && (nr2 - noon) <= 86400);
	let lt2 = localtime(nr2);
	ok('rolled-over slot is still 04:30:00', lt2.hour == 4 && lt2.min == 30 && lt2.sec == 0);
}

// 4. watchdog recovery decision. Gate order: master switch + watchdog option,
//    pinned server, unhealthy state, grace period, cooldown with exponential
//    backoff. Getting the backoff wrong means a dead server pool gets hammered
//    with a full rotation attempt every tick.
{
	let s = { enabled: true, watchdog: true, fixed_server: '' };
	let now = 100000;
	let ds = now - 120; // unhealthy for 120s, the 60s grace has elapsed

	// Option / master gates.
	ok('recover: watchdog off -> false',
		should_recover({ ...s, watchdog: false }, 'degraded', ds, 0, 0, now) == false);
	ok('recover: instance disabled -> false',
		should_recover({ ...s, enabled: false }, 'degraded', ds, 0, 0, now) == false);
	ok('recover: pinned server -> false',
		should_recover({ ...s, fixed_server: 'NL#85' }, 'degraded', ds, now - 1000, 0, now) == false);

	// State gate. 'connecting' counts as unhealthy on purpose: a tunnel that
	// never completes its first handshake would otherwise sit there forever.
	ok('recover: connected -> false', should_recover(s, 'connected', 0, 0, 0, now) == false);
	ok('recover: not_configured -> false', should_recover(s, 'not_configured', 0, 0, 0, now) == false);
	ok('recover: connecting within grace -> false',
		should_recover(s, 'connecting', now - 30, 0, 0, now) == false);
	ok('recover: connecting past grace -> true',
		should_recover(s, 'connecting', ds, 0, 0, now) == true);
	ok('recover: disconnected past grace -> true',
		should_recover(s, 'disconnected', ds, 0, 0, now) == true);

	// Grace gate: absorbs transient rekeys and the post-apply window.
	ok('recover: within grace -> false', should_recover(s, 'degraded', now - 30, 0, 0, now) == false);
	ok('recover: exactly at grace -> true', should_recover(s, 'degraded', now - 60, 0, 0, now) == true);
	ok('recover: no degraded_since -> false', should_recover(s, 'degraded', 0, 0, 0, now) == false);

	// First attempt of an episode ignores the cooldown entirely.
	ok('recover: grace elapsed, never recovered -> true',
		should_recover(s, 'degraded', ds, 0, 0, now) == true);

	// Cooldown with exponential backoff: 120s, 240s, 480s, then clamped at 900s.
	ok('recover: 1st retry within base cooldown -> false',
		should_recover(s, 'degraded', ds, now - 60, 1, now) == false);
	ok('recover: 1st retry after base cooldown -> true',
		should_recover(s, 'degraded', ds, now - 120, 1, now) == true);
	ok('recover: 2nd retry before doubled cooldown -> false',
		should_recover(s, 'degraded', ds, now - 180, 2, now) == false);
	ok('recover: 2nd retry after doubled cooldown -> true',
		should_recover(s, 'degraded', ds, now - 240, 2, now) == true);
	ok('recover: 3rd retry before 480s cooldown -> false',
		should_recover(s, 'degraded', ds, now - 300, 3, now) == false);
	ok('recover: 3rd retry after 480s cooldown -> true',
		should_recover(s, 'degraded', ds, now - 480, 3, now) == true);

	// Backoff clamps to COOLDOWN_MAX so a long outage keeps retrying hourly-ish
	// rather than drifting to never.
	ok('recover: 4th retry hits the 900s cap -> false',
		should_recover(s, 'degraded', ds, now - 899, 4, now) == false);
	ok('recover: 4th retry after the cap -> true',
		should_recover(s, 'degraded', ds, now - 900, 4, now) == true);
	ok('recover: clamped backoff not elapsed -> false',
		should_recover(s, 'degraded', ds, now - 600, 10, now) == false);
	ok('recover: clamped backoff elapsed -> true',
		should_recover(s, 'degraded', ds, now - 900, 10, now) == true);
	// The shift is clamped at 20; an instance dead for weeks must not overflow
	// it into a nonsense (or negative) cooldown.
	ok('recover: absurd failure count still recovers after the cap',
		should_recover(s, 'degraded', ds, now - 900, 5000, now) == true);
	ok('recover: absurd failure count still respects the cap',
		should_recover(s, 'degraded', ds, now - 899, 5000, now) == false);
}

// 5. watchdog state transitions: how the daemon folds one status() reading into
//    the persisted timers, once per tick.
{
	let now = 100000;

	// Entering an unhealthy state stamps degraded_since exactly once.
	let u = watchdog_update('degraded', { degraded_since: 0, last_recover: 0, recover_fails: 0 }, now, true);
	eq('watchdog: degraded stamps degraded_since', u.degraded_since, now);
	eq('watchdog: stamp keeps fails', u.recover_fails, 0);

	// Staying unhealthy must keep the ORIGINAL stamp, or the grace period would
	// restart every tick and the watchdog would never fire.
	u = watchdog_update('degraded', { degraded_since: now - 90, last_recover: now - 60, recover_fails: 1 }, now, true);
	eq('watchdog: still degraded keeps the stamp', u.degraded_since, now - 90);
	eq('watchdog: still degraded keeps the last recovery', u.last_recover, now - 60);
	eq('watchdog: still degraded keeps fails', u.recover_fails, 1);

	// A healthy tunnel ends the episode: timers and backoff reset together.
	u = watchdog_update('connected', { degraded_since: now - 90, last_recover: now - 60, recover_fails: 3 }, now, true);
	eq('watchdog: connected clears every timer',
		[ u.degraded_since, u.last_recover, u.recover_fails ], [ 0, 0, 0 ]);

	// connecting opens the grace window before the first handshake exists.
	u = watchdog_update('connecting', { degraded_since: 0, last_recover: 0, recover_fails: 0 }, now, true);
	eq('watchdog: connecting stamps degraded_since', u.degraded_since, now);
	u = watchdog_update('disconnected', { degraded_since: 0, last_recover: 0, recover_fails: 0 }, now, true);
	eq('watchdog: disconnected stamps degraded_since', u.degraded_since, now);

	// Instances that are switched off or unconfigured start a clean episode
	// when they become eligible again, instead of inheriting stale backoff.
	let stale = { degraded_since: now - 90, last_recover: now - 60, recover_fails: 2 };
	u = watchdog_update('disconnected', stale, now, false);
	eq('watchdog: inactive clears every timer',
		[ u.degraded_since, u.last_recover, u.recover_fails ], [ 0, 0, 0 ]);
	u = watchdog_update('not_configured', stale, now, true);
	eq('watchdog: not configured clears every timer',
		[ u.degraded_since, u.last_recover, u.recover_fails ], [ 0, 0, 0 ]);
	// A missing state file must not crash the daemon's first tick.
	u = watchdog_update('degraded', null, now, true);
	eq('watchdog: absent state starts a fresh episode',
		[ u.degraded_since, u.last_recover, u.recover_fails ], [ now, 0, 0 ]);

	// Only a genuinely failed recovery advances the backoff.
	eq('watchdog: failed result increments backoff',
		watchdog_result_update({ error: 'no working server found' }, 0), 1);
	eq('watchdog: skipped no-op increments backoff',
		watchdog_result_update({ skipped: true, reason: 'no other server for the current selection' }, 1), 2);
	eq('watchdog: success keeps backoff',
		watchdog_result_update({ ok: true, server: 'NL#85' }, 2), 2);
	// Losing the rotation-lock race is not a failure — another worker owns the
	// attempt; counting it would back the watchdog off for someone else's work.
	eq('watchdog: lock skip keeps backoff',
		watchdog_result_update({ skipped: true, reason: 'rotation already running' }, 2), 2);
	eq('watchdog: a null result counts as a failure', watchdog_result_update(null, 0), 1);
	eq('watchdog: a negative counter is normalized', watchdog_result_update(null, -5), 1);
}

// 6. Key registration renewal, at the exact thresholds. The provider's own
//    refresh_at wins; without one the registration is renewed RENEW_MARGIN
//    (7 days) before it expires, or halfway through its life when that comes
//    later. Session upkeep is the provider's maintain(), not decided here.
{
	let now = 100000;
	const MARGIN = 7 * 86400;
	// Registered long ago, so the halfway point is well before the margin.
	let rec = (reg) => ({ provider: 'local', registration: reg, registered_at: now - 365 * 86400 });

	eq('registration: exactly at the renew margin renews',
		should_renew_registration(rec({ expires_at: now + MARGIN }), now), true);
	eq('registration: one second before the margin waits',
		should_renew_registration(rec({ expires_at: now + MARGIN + 1 }), now), false);
	// The provider's refresh_at wins over the margin, in both directions.
	eq('registration: refresh_at exactly reached renews',
		should_renew_registration(rec({ expires_at: now + 365 * 86400, refresh_at: now }), now), true);
	eq('registration: refresh_at in the future is respected',
		should_renew_registration(rec({ expires_at: now + MARGIN - 1, refresh_at: now + 1 }), now), false);
	eq('registration: a record without an expiry is ignored',
		should_renew_registration(rec({ id: 'x' }), now), false);
	eq('registration: no record, nothing to renew', should_renew_registration(null, now), false);
	// A short registration is not renewed the moment it is made: halfway
	// through its life comes after the margin here.
	let short = { provider: 'local', registration: { expires_at: now + 3 * 86400 },
		registered_at: now - 86400 };
	eq('registration: a short one waits for its halfway point',
		should_renew_registration(short, now), false);
	eq('registration: and renews once it is reached',
		should_renew_registration(short, now + 86400), true);
}

// 7. Watchdog metadata shares the per-instance rotation state file. A recovery
//    must persist last_recover/recover_fails WITHOUT clobbering the rotation
//    clock — losing last_attempt would make the daemon rotate again on the very
//    next tick.
{
	let state_path = RUN + '/burrow/burrow_rotate_state_main.json';
	unlink(state_path);
	_rotate.mark_attempt(1000, 'main');
	_rotate.record({ degraded_since: 2000 }, 'main');
	_rotate.record({ last_recover: 3000, recover_fails: 1 }, 'main');
	let st = _rotate.read_state('main');
	eq('watchdog: recovery keys persisted',
		[ st.last_recover, st.recover_fails, st.degraded_since ], [ 3000, 1, 2000 ]);
	eq('watchdog: rotation clock untouched', _rotate.last_attempt_ts('main'), 1000);
	unlink(state_path);
}

// 8. Concurrent state writers. The daemon tick and a forked rotation worker
//    both call record(), which is a read-modify-write cycle over one JSON file.
//    Without the state lock the later writer resurrects a stale snapshot and
//    silently drops the other one's field. Proven with a REAL second ucode
//    process, because an in-process test cannot exercise flock() at all.
{
	let state_path = RUN + '/burrow/burrow_rotate_state_main.json';
	let state_lock_path = RUN + '/burrow_rotate_state_main.lock';
	let child_script = RUN + '/burrow_record_child.uc';
	unlink(state_path);
	unlink(state_lock_path);

	_rotate.record({ base: 1 }, 'main');
	// Snapshot taken BEFORE the child runs: this is exactly the stale view a
	// racing writer would hold.
	let parent_snapshot = _rotate.read_state('main');

	let state_lock = _cmn.acquire_lock(state_lock_path, 30);
	ok('concurrent: test acquired the state lock', state_lock != null);
	writefile(child_script,
		"'use strict';\nrequire('burrow.rotate').record({ child_writer: 1 }, 'main');\n");

	let libdir = replace(RPCD, /\/rpcd\/ucode\/burrow\.uc$/, '/ucode');
	let mocks = replace(sourcepath(), /\/[^\/]+$/, '') + '/mocks';
	// A minimal ucode build (CI, dev hosts) ships fs.so/math.so outside the
	// default search path; forward run.sh's extra -L so the child resolves them.
	let child_argv = [
		getenv('UCODE') || 'ucode',
		'-L', mocks + '/*.uc',
		'-L', libdir + '/*.uc'
	];
	let extra_l = getenv('UCODE_EXTRA_L');
	if (extra_l)
		push(child_argv, '-L', extra_l);
	push(child_argv, '-S', child_script);

	let child = _cmn.open_cmd(child_argv, 'r');
	ok('concurrent: child writer started', child != null);
	// Let the child reach record() and block on the lock we are holding.
	sleep(100);
	parent_snapshot.parent_writer = 1;
	_cmn.atomic_write(state_path, sprintf('%J', parent_snapshot));
	_cmn.release_lock(state_lock);
	child.read('all');
	child.close();

	let concurrent = _rotate.read_state('main');
	eq('concurrent: both writers survive the race',
		[ concurrent.parent_writer, concurrent.child_writer ], [ 1, 1 ]);
	eq('concurrent: the pre-existing field survives too', concurrent.base, 1);

	unlink(child_script);
	unlink(state_path);
	unlink(state_lock_path);
}

// ── stopping the daemon's jobs ───────────────────────────────────────────
// stop_jobs on a made-up host: its clock advances only when the code pauses,
// and a pause costs `cost` seconds of it however short it asks for, as on a
// loaded router where every scan of /proc takes its time.
{
	let SVC = require('burrow.service');
	let run = function(procs, cost, deaf) {
		let t = 0, sent = [], sleeps = 0, logged = [];
		let living = {};
		for (let p, id in procs)
			living[p] = true;
		let killed_at = null;
		let r = SVC.stop_jobs({
			scan: () => {
				let out = {};
				for (let p, id in procs)
					if (living[p] && !(deaf.hidden && deaf.hidden[p]))
						out[p] = id;
				return out;
			},
			alive: (p, id) => living[p] === true,
			signal: (sig, pids) => {
				push(sent, [ sig, ...pids ]);
				for (let p in pids)
					if (sig == 'KILL' || !(deaf[p]))
						living[p] = false;
				if (sig == 'KILL')
					killed_at = t;
			},
			mono: () => t,
			sleep: (ms) => { sleeps++; t += cost; },
			log: (m) => push(logged, m)
		});
		return { r: r, sent: sent, sleeps: sleeps, killed_at: killed_at, logged: logged, t: t };
	};
	let x = run({ '100': '100 1', '101': '101 1' }, 0.05, {});
	ok('jobs that end on SIGTERM are not killed', length(x.r) == 0 && length(filter(x.sent, (s) => s[0] == 'KILL')) == 0 &&
		x.sent[0][0] == 'TERM' && length(x.sent[0]) == 3);
	// A process that ignores SIGTERM, on a host where each pause costs 0.3 s:
	// killed when 1.5 s have passed, not after thirty pauses.
	x = run({ '200': '200 1' }, 0.3, { '200': true });
	ok('one that ignores SIGTERM is killed at the deadline, measured on the clock',
		x.killed_at != null && x.killed_at >= SVC.STOP_TERM_S && x.killed_at < SVC.STOP_TERM_S + 0.3 && x.sleeps < 10,
		sprintf('%J', x));
	// With no clock at all, the pauses are counted: a stop still ends.
	let blind = (function() {
		let living = true, sent = [], sleeps = 0;
		SVC.stop_jobs({
			scan: () => (living ? { '400': '400 1' } : {}),
			alive: () => living,
			signal: (sig, pids) => { push(sent, sig); if (sig == 'KILL') living = false; },
			mono: () => null,
			sleep: () => { sleeps++; if (sleeps > 1000) die('no end'); },
			log: () => null
		});
		return { sent: sent, sleeps: sleeps };
	})();
	ok('with no clock it kills after its counted pauses, and ends', index(blind.sent, 'KILL') >= 0 &&
		blind.sleeps >= SVC.STOP_TERM_S / 0.05 && blind.sleeps <= SVC.STOP_TERM_S / 0.05 + 2, sprintf('%J', blind));
	ok('it is told once, then killed once', length(filter(x.sent, (s) => s[0] == 'TERM')) == 1 &&
		length(filter(x.sent, (s) => s[0] == 'KILL')) == 1 && length(x.logged) == 1);
	// A process no longer in the tree (its parent went first) is still
	// stopped: it was seen.
	x = (function() {
		let procs = { '300': '300 1', '301': '301 1' };
		let living = { '300': true, '301': true }, t = 0, sent = [], scans = 0;
		SVC.stop_jobs({
			scan: () => { scans++; let o = {}; if (scans == 1) o['301'] = '301 1'; if (living['300']) o['300'] = '300 1'; return o; },
			alive: (p, id) => living[p] === true,
			signal: (sig, pids) => { push(sent, [ sig, ...pids ]); for (let p in pids) if (sig == 'KILL' || p == '300') living[p] = false; },
			mono: () => t, sleep: (ms) => { t += 0.1; }, log: () => null
		});
		return sent;
	})();
	ok('a process gone from the tree after it was seen is still killed',
		length(filter(x, (s) => s[0] == 'KILL' && index(s, '301') > 0)) == 1, sprintf('%J', x));
}

// ── a lock file of 0.1.x at a lock's name ────────────────────────────────
// 0.1.x held a lock by the file of its name, an owner record in it, and no
// flock (burrow.common legacy_held). A record of a process that still runs
// makes the lock busy, so a 0.1.x operation still running through an
// upgrade is waited for; one of a process that is gone holds nothing. A
// time, as 0.1.x plain locks wrote, holds a plain lock until the file is
// older than the lock's max_age, and an owned one not at all. The file is
// never changed.
{
	let dir = getenv('BURROW_RUN_DIR') || '/tmp';
	for (let kind in [ 'plain', 'owned' ]) {
		let path = dir + '/test_old_record_' + kind + '.lock';
		let take = () => (kind == 'plain') ? _cmn.acquire_lock(path, 600) : _cmn.acquire_owned_lock(path);
		let give = (t) => (kind == 'plain') ? _cmn.release_lock(t) : _cmn.release_owned_lock(t);
		let label = (kind == 'plain') ? 'a plain' : 'an owned';
		writefile(path, '1 1\n');
		let got = take();
		ok(sprintf('%s lock whose 0.1.x file names a process that is gone is free', label),
			got == path && trim(readfile(path)) == '1 1');
		give(got);
		let stamp = sprintf('%d', time());
		writefile(path, stamp + '\n');
		got = take();
		if (kind == 'plain')
			ok('a plain lock whose 0.1.x file holds a time is busy while the file is younger than max_age',
				got == null && _cmn.lock_busy(path, 600) === true && trim(readfile(path)) == stamp);
		else
			ok('an owned lock whose 0.1.x file holds a time is free', got == path && trim(readfile(path)) == stamp);
		give(got);
		system([ 'touch', '-d', sprintf('@%d', time() - 601), path ]);
		got = take();
		ok(sprintf('%s lock whose 0.1.x file holds a time older than max_age is free', label),
			got == path && trim(readfile(path)) == stamp);
		give(got);
		// Anything but exactly one record holds nothing, a live owner's or a
		// fresh time inside it included.
		let me_rec = _cmn.lock_owner();
		for (let raw in [ me_rec + '\ntrailing', 'trailing\n' + me_rec, me_rec + '\n\n', sprintf('%d\ntrailing', time()),
		                  sprintf('%d junk', time()), me_rec + ' 7' ]) {
			writefile(path, raw);
			got = take();
			ok(sprintf('%s lock whose 0.1.x file is not one record (%J) is free', label, raw), got == path &&
				readfile(path) == raw);
			give(got);
		}
		let live = _cmn.lock_owner();
		writefile(path, live + '\n');
		ok(sprintf('%s lock whose 0.1.x file names a process that runs is busy', label), take() == null &&
			_cmn.lock_busy(path) === true);
		ok('and the file is left as it was', trim(readfile(path)) == live);
		unlink(path);
		unlink(_cmn.lock_file(path));
	}
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL SERVICE TESTS PASSED');
exit(fails ? 1 : 0);
