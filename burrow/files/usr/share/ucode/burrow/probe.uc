// SPDX-License-Identifier: MIT
// Liveness of a process tunnel: one probe sent through its TUN, the result
// kept with the identity of the engine it is about, and the verify that
// accepts only a probe of the generation the caller has just confirmed.
//
// once(dev, deadline): for each target (the instance's probe_targets,
// IPv4 literals; default 1.1.1.1 and 9.9.9.9), `ping -c 1 -W <at most 2>
// -I <dev>`; when none answers, `curl --interface <dev>` of an IP-literal
// URL (no DNS). A miss only when both steps ran and failed. Bound to the
// TUN (-I, --interface), the probe can be answered only through it, and as
// root it is outside the engine uid's filter. Every command gets at most
// the time left before `deadline` (monotonic ms) and is killed there.
//
// The record, <tunnel dir>/<iface>/probe.json (deleted with the engine's
// files by the stop protocol): { tag, ok_at, tried_at, misses }. `tag` is
// the engine's identity as pubstate records it, { gen, pid, start, boot };
// a result is recorded only when that identity is the published one and
// its process is still that process, before and after the probe. Times are
// on the monotonic clock in ms. A record of another tag is no result.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const E = require('burrow.engine');

const DEFAULT_TARGETS = [ '1.1.1.1', '9.9.9.9' ];
const TRACE_URL = 'https://1.1.1.1/cdn-cgi/trace';
const PING_MOST_S = 2;
const CURL_MOST_S = 5;
// What one probe of the tick may take: every target's ping and the curl.
const TICK_BUDGET_MS = 15000;
// The shortest verify, in seconds (the instance's verify_timeout, if longer).
const VERIFY_LEAST_S = 10;
const VERIFY_STEP_MS = 1000;
// The body of the trace, at most (external_ip), and curl's time for it.
const TRACE_MOST = 4096;
const EXTERNAL_IP_MOST_S = 8;

// The JSON object at `path`, or null. Declared before `io`, whose read of
// the publisher's state calls it: a name declared after a function is not
// that function's to call.
function load_json(path) {
	let raw = readfile(path);
	if (raw == null)
		return null;
	try {
		let v = json(raw);
		return (type(v) == 'object') ? v : null;
	} catch (e) {
		return null;
	}
}

// What a test may replace.
const io = {
	// Runs shell command `cmd`, killed after `ms` or at the deadline in
	// force (burrow.common shell_bounded): its exit code (-9 when killed),
	// null when it was not started for lack of time, { why } when it was
	// not started for another reason (its files could not be had).
	system: function(cmd, ms) {
		let r = _common.shell_bounded(cmd, ms);
		return (r.ran === false && r.why != null) ? { why: r.why } : r.code;
	},
	// Runs `argv` the same way, its output captured (at most `most` bytes):
	// { code, stdout }.
	run: function(argv, ms, most) { return _common.run_bounded(argv, ms, most); },
	mono_ms: function() {
		let c = global.clock(true);
		return (type(c) == 'array') ? c[0] * 1000 + int(c[1] / 1000000) : null;
	},
	sleep: function(ms) { sleep(ms); },
	// The publication's state (burrow.publish read_pubstate): null when
	// there is none, { unknown: why } when it is unknown.
	pubstate: function() {
		let rd = require('burrow.publish').read_pubstate();
		return (rd.state == 'unknown') ? { unknown: rd.why } : ((rd.state == 'valid') ? rd.ps : null);
	},
	identity: function(pid) { return E.identity(pid); }
};


function ipv4(a) {
	let w = _common.ip_words(a);
	return (w != null && !w.v6) ? a : null;
}

// The probe targets of instance `name`: its probe_targets option (a list,
// or words in one string), IPv4 literals only; the default when it names
// none.
function targets(uci, name) {
	let v = _common.validate_instance(name) ? uci.get('burrow', name, 'probe_targets') : null;
	let words = (type(v) == 'array') ? v : ((type(v) == 'string') ? split(trim(v), /[ \t]+/) : []);
	let out = filter(map(words, (w) => ipv4(w)), (w) => w != null);
	return length(out) ? out : [ ...DEFAULT_TARGETS ];
}

// One probe through device `dev`, ending by `deadline` (monotonic ms):
// { ok: true, via, target? }, { ok: false, why } when both steps ran and
// failed, or { ok: null, why } when it could not be made (no result).
function once(dev, deadline, tg) {
	if (!_common.validate_interface(dev))
		return { ok: null, why: 'no device to probe through' };
	tg = (type(tg) == 'array' && length(tg)) ? tg : DEFAULT_TARGETS;
	// What is left of `deadline`, and of the deadline in force when there
	// is one (burrow.common with_deadline).
	let left = function() {
		let t = io.mono_ms();
		if (type(t) != 'int' || type(deadline) != 'int')
			return null;
		let l = deadline - t, outer = _common.time_left();
		return (outer != null && outer * 1000 < l) ? outer * 1000 : l;
	};
	for (let t in tg) {
		let l = left();
		if (l == null)
			return { ok: null, why: 'the clock does not answer' };
		let w = int(l / 1000);
		if (w > PING_MOST_S)
			w = PING_MOST_S;
		if (w < 1)
			return { ok: null, why: 'the time ran out before the probe ended' };
		let cmd = sprintf('exec ping -q -c 1 -W %d -I %s %s >/dev/null 2>&1', w, _common.sh_quote(dev),
			_common.sh_quote(t));
		let ms = (w + 1) * 1000;
		let code = io.system(cmd, (ms < l) ? ms : l);
		if (code == null)
			return { ok: null, why: 'the time ran out before the probe ended' };
		if (type(code) == 'object')
			return { ok: null, why: 'the probe could not run: ' + code.why };
		if (code == 0)
			return { ok: true, via: 'ping', target: t };
	}
	let l = left();
	if (l == null)
		return { ok: null, why: 'the clock does not answer' };
	let m = int(l / 1000);
	if (m > CURL_MOST_S)
		m = CURL_MOST_S;
	if (m < 1)
		return { ok: null, why: 'the time ran out before the probe ended' };
	let cmd = sprintf('exec curl --interface %s -s -o /dev/null -m %d %s >/dev/null 2>&1', _common.sh_quote(dev), m,
		_common.sh_quote(TRACE_URL));
	let ms = (m + 1) * 1000;
	let code = io.system(cmd, (ms < l) ? ms : l);
	if (code == null)
		return { ok: null, why: 'the time ran out before the probe ended' };
	if (type(code) == 'object')
		return { ok: null, why: 'the probe could not run: ' + code.why };
	if (code == 0)
		return { ok: true, via: 'curl' };
	return { ok: false, why: 'no answer through ' + dev };
}

// The tag of a published engine record `e`: { gen, pid, start, boot }, or
// null when it is not a whole one.
function tag_of(e) {
	if (type(e) != 'object' || !E.is_gen(e.gen) || type(e.pid) != 'int' || e.pid <= 0 ||
	    type(e.start) != 'string' || type(e.boot) != 'string')
		return null;
	return { gen: e.gen, pid: e.pid, start: e.start, boot: e.boot };
}

function same_tag(a, b) {
	return type(a) == 'object' && type(b) == 'object' && a.gen === b.gen && a.pid === b.pid &&
		a.start === b.start && a.boot === b.boot;
}

function record_path(iface) {
	return E.tunnel_dir() + '/' + iface + '/' + E.PROBE_FILE;
}

// The probe record of device `iface`, or null.
function read_record(iface) {
	if (!_common.validate_interface(iface))
		return null;
	let r = load_json(record_path(iface));
	return (r != null && tag_of(r.tag) != null && type(r.misses) == 'int' && type(r.tried_at) == 'int') ? r : null;
}

function note_held(iface, tag, res, now) {
	let prev = read_record(iface);
	if (prev != null && !same_tag(prev.tag, tag))
		prev = null;
	if (type(res) != 'object' || (res.ok !== true && res.ok !== false) || type(now) != 'int')
		return prev;
	let rec = { tag: tag, ok_at: (prev != null) ? prev.ok_at : null, tried_at: now,
		misses: (prev != null) ? prev.misses : 0 };
	if (res.ok === true) {
		rec.ok_at = now;
		rec.misses = 0;
	} else {
		rec.misses++;
	}
	// Into the instance's directory as the engine's start left it (only
	// root writes there), never one made here: no directory, no record.
	if (E.instance_dir_state(iface).dir == null)
		return rec;
	_common.atomic_write(record_path(iface), sprintf('%J', rec), 0o600);
	return rec;
}

// The longest wait for the lock of a probe record.
const NOTE_LOCK_WAIT_MS = 2000;

// Records result `res` of a probe of the engine tagged `tag` on `iface`,
// at `now`: a success sets ok_at and clears the misses, a miss counts one;
// no result records nothing. A record of another tag starts afresh. The
// record is read and written under a lock of its own (waited for at most
// NOTE_LOCK_WAIT_MS, never past the deadline in force), in the private
// directory (burrow.common private_path), where no other user can make or
// hold it: a result is never lost to another written in between. Returns
// the record, or null when the lock could not be had (nothing recorded).
function note(iface, tag, res, now) {
	if (!_common.validate_interface(iface))
		return null;
	let lp = _common.private_path('burrow_probe_' + iface + '.lock');
	if (lp.why != null)
		return null;
	let path = lp.path;
	let lock = null;
	for (let waited = 0; !lock; waited += 20) {
		lock = _common.acquire_owned_lock(path);
		if (lock || waited >= NOTE_LOCK_WAIT_MS || _common.expired())
			break;
		sleep(20);
	}
	if (!lock)
		return null;
	return _common.holding(lock, () => note_held(iface, tag, res, now));
}

// The published engine of instance `name`: { tun, tag } (tag null when
// none is recorded).
// A state that is unknown publishes no engine that is known: none (no
// probe is attributed, no verify confirmed).
function published(name) {
	let ps = io.pubstate();
	if (ps != null && ps.unknown != null)
		return { tun: null, tag: null };
	let inst = (ps && type(ps.instances) == 'object' && type(ps.instances[name]) == 'object') ? ps.instances[name] : {};
	return { tun: _common.validate_interface(inst.tun), tag: tag_of(inst.engine) };
}

// Whether the process of `tag` is still that process.
function still(tag) {
	let id = io.identity(tag.pid);
	return type(id) == 'object' && id.start === tag.start && id.boot === tag.boot;
}

// One probe of the engine tagged `tag` on `iface`, attributed to it only
// when it is the published one and its process is still it, before and
// after: the record, or null (no result).
function probe_tag(name, iface, tag, deadline, tg) {
	let p = published(name);
	if (!same_tag(p.tag, tag) || !still(tag))
		return null;
	let res = once(iface, deadline, tg);
	let t = io.mono_ms();
	p = published(name);
	if (!same_tag(p.tag, tag) || !still(tag))
		return null;
	return note(iface, tag, res, t);
}

// The tick's probe of process instance `name`: the record after it, or
// null when no engine of it is published (nothing probed) or no result.
function tick(name, uci) {
	uci = uci || cursor();
	let p = published(name);
	if (p.tag == null || p.tun == null)
		return null;
	let now = io.mono_ms();
	if (type(now) != 'int')
		return null;
	return probe_tag(name, p.tun, p.tag, now + TICK_BUDGET_MS, targets(uci, name));
}

// Whether the engine of instance `name` tagged `tag` (the identity the
// caller has just confirmed) answers through its tunnel within `seconds`
// (default: the instance's verify_timeout, at least 10 s), bounded by the
// deadline in force (burrow.common time_left): { ok: true } or { ok:
// false, why }. A probe of any other identity, by the tick or by this,
// counts as no result.
function verify_alive(name, seconds, tag, uci) {
	uci = uci || cursor();
	tag = tag_of(tag);
	if (tag == null)
		return { ok: false, why: 'no engine identity to verify' };
	let s = _common.load_settings(uci, name);
	let secs = (type(seconds) == 'int' && seconds > 0) ? seconds :
		((type(s.verify_timeout) == 'int' && s.verify_timeout > VERIFY_LEAST_S) ? s.verify_timeout : VERIFY_LEAST_S);
	let bound = _common.time_left();
	if (bound != null && bound < secs)
		secs = (bound > 0) ? bound : 0;
	let start = io.mono_ms();
	if (type(start) != 'int')
		return { ok: false, why: 'the clock does not answer' };
	let deadline = start + secs * 1000;
	let tg = targets(uci, name);
	let iface = published(name).tun || _common.validate_interface(s.interface);
	let seen = false;
	// A success is taken only as it stands when taken: a record of exactly
	// this tag, its time between the verify's start and now, the tag still
	// the published one and its process still that process. Anything else
	// is no result.
	let accept = function(rec) {
		if (rec == null || !same_tag(rec.tag, tag) || type(rec.ok_at) != 'int' || rec.ok_at < start)
			return false;
		let now = io.mono_ms();
		return type(now) == 'int' && rec.ok_at <= now && same_tag(published(name).tag, tag) && still(tag);
	};
	for (;;) {
		if (accept(read_record(iface)))
			return { ok: true };
		let r = probe_tag(name, iface, tag, deadline, tg);
		if (r != null)
			seen = true;
		if (accept(r))
			return { ok: true };
		let t = io.mono_ms();
		if (type(t) != 'int' || t + VERIFY_STEP_MS > deadline)
			break;
		io.sleep(VERIFY_STEP_MS);
	}
	return { ok: false, why: seen ? sprintf('generation %s did not answer through %s within %d s', substr(tag.gen, 0, 12),
		iface, secs) : sprintf('the engine running is not generation %s as confirmed (pid %d)', substr(tag.gen, 0, 12),
		tag.pid) };
}

// The external address the trace of 1.1.1.1 reports (`code`: its HTTP
// status, `body` its body): the one `ip=` line's value, IPv4 or IPv6, or
// null for anything else (not 200, no or several `ip=` lines, junk, a body
// over TRACE_MOST bytes).
function trace_ip(code, body) {
	if (code !== 200 || type(body) != 'string' || length(body) > TRACE_MOST)
		return null;
	let found = [];
	for (let line in split(body, '\n')) {
		line = rtrim(line, '\r');
		if (substr(line, 0, 3) == 'ip=')
			push(found, substr(line, 3));
	}
	if (length(found) != 1 || _common.ip_words(found[0]) == null)
		return null;
	return found[0];
}

// The external address of a process instance's tunnel `iface`: { ip,
// interface } or { error }. curl gets at most 8 s, less when the deadline
// in force leaves less (none when nothing is left), and is killed a second
// after that.
function external_ip(iface) {
	if (!_common.validate_interface(iface))
		return { error: 'could not determine the external IP' };
	let m = EXTERNAL_IP_MOST_S, outer = _common.time_left();
	if (outer != null && outer < m)
		m = outer;
	if (m < 1)
		return { error: 'could not determine the external IP' };
	let r = io.run([ 'curl', '--interface', iface, '-s', '-m', '' + m, '--max-filesize', '' + TRACE_MOST, '-w',
		'%{http_code}', TRACE_URL ], (m + 1) * 1000, TRACE_MOST + 3);
	let out = (type(r) == 'object' && type(r.stdout) == 'string') ? r.stdout : '';
	let code = (r.code == 0 && length(out) >= 3) ? substr(out, length(out) - 3) : '';
	let ip = match(code, /^[0-9]{3}$/) ? trace_ip(int(code), substr(out, 0, length(out) - 3)) : null;
	return (ip != null) ? { ip: ip, interface: iface } : { error: 'could not determine the external IP' };
}

return { io, once, targets, tag_of, same_tag, read_record, note, tick, verify_alive, trace_ip, external_ip,
	DEFAULT_TARGETS, TRACE_URL, TICK_BUDGET_MS, VERIFY_LEAST_S, TRACE_MOST };
