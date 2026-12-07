// SPDX-License-Identifier: MIT
// The publisher: the only writer and the only loader of `table inet burrow`
// (burrow.guards renders it), and the only writer of the state that says
// what is published (pubstate.json).
//
// publish(mode), mode 'boot', 'update' or 'uninstall', under one lock that
// nothing else is taken inside of (no provider call, no network, no other
// lock). While the package is being removed (burrow.common uninstall_held
// and removal_state: running) and once its removal has ended well (ended),
// every publication is an uninstall one, whatever mode is asked: the
// removal is final. While a removal is pending (the mark set, its process
// gone and no end recorded: it failed, or a reboot cut it short) every
// publication is a held one: the claims stay guarded as configured and no
// engine is admitted, so the networks stay cut off and the router keeps
// refusing their DNS until the removal is retried or the package kept. In
// this order:
//
//   1. Inputs: the committed configuration, every process instance's
//      intent.json, pubstate.json and the ownership record tunnels.json.
//   2. Claims: every enabled process instance's source networks go through
//      claim admission (burrow.routing claim_admission). An admitted claim
//      replaces the instance's last safe one; a refused one is recorded in
//      claim_refused, and what it guarded is kept by the invariant below. A claim whose
//      mapping changed loses its activation. A disabled or deleted instance,
//      and every instance on uninstall, is released once nothing of its
//      engine is left or can be: no stop debt, no recorded engine, no
//      ownership record (and one that exists but cannot be read counts as
//      one), nothing procd lists (and procd that cannot be asked counts as
//      listing it).
//   3. Engines: an instance's engine is admitted only with an intent to
//      run, no stop debt, no backoff, a known engine uid, a readable
//      ownership record, its configuration ready and committed claims.
//      A claim is committed once burrow.activation established that no
//      offloaded flow of its network is left (activated_epoch): only then
//      does the table let its network forward into its tunnel
//      (protect_pairs, protect_rpairs). Before, the network is guarded and
//      forwards nothing at all.
//      At boot, before netifd has answered, admission works from the
//      configuration alone and the claims are loaded in the minimal form
//      (cut off); the next publication with netifd's answer loads them in
//      full. Over all instances, a binding guarded when the publication
//      starts stays guarded when it ends unless the kernel routes the
//      router's own way out through its device (routing.kernel_way_out),
//      netifd shows its network up on another device, no enabled instance
//      lists its network any more, its network is deleted and netifd no
//      longer has it, or a draining instance still holds it;
//      one nothing else guards is attached to an enabled instance that
//      lists its network.
//   4. Render the whole table from every instance's state, whoever asked.
//      With nothing to protect and no engine there is no table: one that was
//      published is deleted, and otherwise nft is not run at all (a router
//      without process tunnels never sees an nft command from burrow).
//      A rendering equal to the last published one, whose epoch counter is
//      still in the kernel, loads nothing.
//   5. Load it as one batch that carries its own epoch, past both the one
//      persisted and the one the kernel shows (a crash after a load and
//      before the persist leaves the kernel ahead). A batch that does not
//      load is replaced by the minimal one (burrow.guards render_fallback),
//      and the publication is degraded.
//   6. Persist the epoch, the rendering and the claims; keep a copy of the
//      batch for diagnosis only. Boot never reads that copy: it renders
//      from the configuration like every other mode, so a claim committed
//      just before a crash is protected at the next boot.
//   7. Engines: procd's burrow-engines service made to run exactly the
//      admitted engines (engines_phase below), after the table that
//      carries them is loaded.
//
// An ownership record file that is there and cannot be parsed (a power cut
// after a write that was not synced leaves one of zero length) is set
// aside as tunnels.json.bad, logged, and taken as no record, once nothing
// of an engine can be alive: no process anywhere is or may be an engine
// (burrow.engine alive_why), procd answers and lists no engine, and
// pubstate records no engine and no stop owed. Until then it is kept, no
// engine is admitted, and the publication's answer and the log say why.
//
// BURROW_TUNNEL_DIR and BURROW_STATE_DIR relocate /tmp/burrow-tunnel and
// /etc/burrow for the offline suite; BURROW_TEST_ROOT relocates
// /etc/passwd. Nothing on a router sets them.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, writefile, mkdir, chmod, stat, lstat, unlink, rename } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const _tunnel = require('burrow.tunnel');
const _routing = require('burrow.routing');
const G = require('burrow.guards');
const E = require('burrow.engine');

const TUNNEL_DIR = getenv('BURROW_TUNNEL_DIR') || '/tmp/burrow-tunnel';
const STATE_DIR = getenv('BURROW_STATE_DIR') || '/etc/burrow';
const PUBSTATE = TUNNEL_DIR + '/pubstate.json';
const TUNNELS = STATE_DIR + '/tunnels.json';
const NFT_DIR = STATE_DIR + '/nft';
const NFT_COPY = NFT_DIR + '/burrow.nft';
const LOCK = _common.RUN_DIR + '/burrow_tunnel_publish.lock';
const ENGINE_USER = 'burrowtun';
// procd's answer to the engines service calls: bounded by ubus's own -t,
// cut down to what a caller's deadline leaves (common.ubus_timeout).
const UBUS_TIMEOUT_S = '5';
const LOCK_WAIT_MS = 30000;

const io = {
	// nft with `args`; { code, stdout }.
	// `quiet`: a read whose failure is answered here (the table not loaded
	// yet, at every boot), its standard error discarded.
	nft: function(args, quiet) {
		return quiet ? _common.run_quiet([ 'nft', ...args ]) : _common.run([ 'nft', ...args ]);
	},
	netifd_dump: function() {
		return _routing.netifd_dump();
	},
	// The router's local networks a protected network may forward to and
	// from (burrow.routing forward_locals): netifd's dump `data`, the
	// kernel's routes, and `extra`, more devices that are uplinks.
	locals: function(uci, data, extra) {
		return _routing.forward_locals(uci, data, _routing.forward_kernel(extra));
	},
	// The engine user's uid, or null when it does not exist (or is root).
	uid: function() {
		let raw = readfile((getenv('BURROW_TEST_ROOT') || '') + '/etc/passwd') || '';
		for (let line in split(raw, '\n')) {
			let f = split(line, ':');
			if (f[0] == ENGINE_USER && length(f) > 3 && match(f[2], /^[0-9]+$/)) {
				let uid = int(f[2]);
				return (uid > 0) ? uid : null;
			}
		}
		return null;
	},
	now: time,
	// Whether the package is being removed (burrow.common uninstall_held).
	// Where the removal that set the mark is (burrow.common removal_state):
	// null, 'running', 'ended' or 'pending'.
	removal_state: function() {
		return _common.removal_state();
	},
	uninstalling: function() {
		return _common.uninstall_held();
	},
	// procd's view of the engines service: { <iface>: { running, pid,
	// command, respawn } }, an empty object when the service has none, or
	// null when procd could not be asked.
	service_list: function() {
		let r = _common.run([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'service', 'list', sprintf('%J', { name: E.SERVICE }) ]);
		if (r.code != 0)
			return null;
		let v;
		try { v = json(r.stdout || '{}'); } catch (e) { return null; }
		if (type(v) != 'object')
			return null;
		let svc = v[E.SERVICE];
		if (svc == null)
			return {};
		return (type(svc) == 'object' && (svc.instances == null || type(svc.instances) == 'object')) ? (svc.instances || {}) : null;
	},
	// Sets the engines service to `payload` (engine.service_payload): true
	// when ubus answered success.
	service_set: function(payload) {
		return _common.run([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'service', 'set', sprintf('%J', payload) ]).code == 0;
	},
	service_delete: function() {
		return _common.run([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'service', 'delete', sprintf('%J', { name: E.SERVICE }) ]).code == 0;
	},
	// The monotonic clock in ms, and a sleep, for the stop's waits.
	mono_ms: function() {
		let c = global.clock(true);
		return (type(c) == 'array') ? c[0] * 1000 + int(c[1] / 1000000) : null;
	},
	sleep: function(ms) { sleep(ms); },
	kill: function(pid, sig) {
		return _common.run([ 'kill', '-s', sig, '' + pid ]).code == 0;
	},
	// Deletes the TUN `dev` and the rules the core made for its address
	// (burrow.tun remove).
	delete_tun: function(dev) { return require('burrow.tun').remove(dev); },
	// The rule the core made for interface `iface`'s address taken out (a
	// disable or a delete that leaves the device under the name: not the
	// core's to delete). Bool.
	forget_tun: function(iface) { return require('burrow.tun').forget(iface); },
	// What device `dev` is to the engine user `uid` (burrow.engine tun_state).
	tun_state: function(dev, uid) { return E.tun_state(dev, uid); },
	// How long an engine gets to exit before TERM, in ms.
	stop_deadline_ms: 3000,
	// Called right after a batch was applied, before anything is persisted:
	// the tests stop a publication there.
	after_apply: null
};

// Why publication state `ps` is not of the shape its readers rely on, or
// null: a map of instances, each a record whose fields are of the types
// they are read as (absent and null allowed).
function pubstate_shape_why(ps) {
	if (type(ps) != 'object')
		return 'it is not a record';
	if (type(ps.instances) != 'object')
		return 'its instances are not a map';
	for (let k in [ 'epoch', 'drops_total', 'own_bad_at' ])
		if (ps[k] != null && type(ps[k]) != 'int')
			return k + ' is not a number';
	for (let k in [ 'published', 'degraded', 'own_bad_slow' ])
		if (ps[k] != null && type(ps[k]) != 'bool')
			return k + ' is not a flag';
	for (let n, inst in ps.instances) {
		if (type(inst) != 'object')
			return 'the entry of ' + n + ' is not a record';
		if (inst.tun != null && type(inst.tun) != 'string')
			return 'the tunnel of ' + n + ' is not a name';
		for (let k in [ 'engine', 'refused', 'unjudged' ])
			if (inst[k] != null && type(inst[k]) != 'object')
				return 'the ' + k + ' entry of ' + n + ' is not a record';
		for (let k in [ 'activated_epoch', 'backoff_until', 'gave_up_at', 'gave_ups' ])
			if (inst[k] != null && type(inst[k]) != 'int')
				return k + ' of ' + n + ' is not a number';
		for (let k in [ 'last_safe_claims', 'claim_refused' ]) {
			if (inst[k] == null)
				continue;
			if (type(inst[k]) != 'array')
				return k + ' of ' + n + ' is not a list';
			for (let c in inst[k])
				if (type(c) != 'object' || (k == 'last_safe_claims' && type(c.dev) != 'string') ||
				    (c.net != null && type(c.net) != 'string'))
					return k + ' of ' + n + ' holds an entry that is not a claim';
		}
	}
	return null;
}

const PUB_UNKNOWN = 'the publication\'s state cannot be read';

// The publication's state, read and checked: { state: 'absent' } (no file:
// nothing was ever published), { state: 'valid', ps }, or { state:
// 'unknown', why } (there, but unreadable, unparsable or of another shape:
// what it holds is not known, and it is never read as absent).
function read_pubstate() {
	if (lstat(PUBSTATE) == null)
		return { state: 'absent' };
	let raw = _common.read_own(PUBSTATE);
	if (raw == null)
		return { state: 'unknown', why: PUB_UNKNOWN + ' (it cannot be opened)' };
	let ps = null;
	try {
		ps = json(raw);
	} catch (e) {
		return { state: 'unknown', why: PUB_UNKNOWN + ' (it does not parse)' };
	}
	let bad = pubstate_shape_why(ps);
	if (bad != null)
		return { state: 'unknown', why: PUB_UNKNOWN + ' (' + bad + ')' };
	return { state: 'valid', ps: ps };
}

// What the publication holds of instance `name`: { inst } (null when it
// holds nothing of it: absent state, or no entry), or { why } when its
// state is unknown.
function pub_instance(name) {
	let rd = read_pubstate();
	if (rd.state == 'unknown')
		return { why: rd.why };
	return { inst: (rd.state == 'valid') ? rd.ps.instances[name] : null };
}

// The intent of tunnel `iface` (what the reconcile decided: run or stop,
// and a teardown asked for), read and checked: { state: 'absent' }, {
// state: 'valid', intent }, or { state: 'unknown', why } (there, but
// unreadable, unparsable or of another shape: whether it asks to run or for
// a teardown is not known, and it is never read as absent).
function read_intent(iface) {
	let path = TUNNEL_DIR + '/' + iface + '/intent.json';
	if (lstat(path) == null)
		return { state: 'absent' };
	let why = 'the intent of ' + iface + ' cannot be read';
	let raw = _common.read_own(path);
	if (raw == null)
		return { state: 'unknown', why: why + ' (it cannot be opened)' };
	let it = null;
	try {
		it = json(raw);
	} catch (e) {
		return { state: 'unknown', why: why + ' (it does not parse)' };
	}
	let bad = null;
	if (type(it) != 'object')
		bad = 'it is not a record';
	else if (it.run != null && type(it.run) != 'bool')
		bad = 'run is not a flag';
	else if (it.argv != null && type(it.argv) != 'array')
		bad = 'argv is not a list';
	else if ((it.env != null && type(it.env) != 'object') || (it.endpoint != null && type(it.endpoint) != 'object'))
		bad = 'env or endpoint is not a record';
	else
		for (let k in [ 'teardown', 'reason', 'gen', 'config_sha', 'bound_if', 'dns4', 'dns' ])
			if (it[k] != null && type(it[k]) != 'string') {
				bad = k + ' is not a string';
				break;
			}
	if (bad != null)
		return { state: 'unknown', why: why + ' (' + bad + ')' };
	return { state: 'valid', intent: it };
}

function save_json(path, v) {
	return _common.atomic_write(path, sprintf('%J', v), 0o600);
}

// A directory of the publisher's, created with `mode` exactly (not as the
// umask leaves it) when it is missing.
function ensure_dir(path, mode) {
	if (!stat(path) && mkdir(path, mode))
		chmod(path, mode);
	return stat(path) != null;
}

// The epoch and the engine drop count of the table in the kernel; zeros
// when there is none.
function kernel_state() {
	let r = io.nft([ 'list', 'table', 'inet', 'burrow' ], true);
	if (r.code != 0)
		return { present: false, epoch: 0, drops: 0 };
	let out = r.stdout || '';
	let epoch = 0;
	for (let m in (match(out, /counter burrow_epoch_([0-9]+) \{/g) || []))
		if (int(m[1]) > epoch)
			epoch = int(m[1]);
	// nft prints a counter over several lines, and how a bracket expression
	// treats a line break differs between ucode releases: the counter's
	// block is cut out first and only then searched.
	let drops = 0;
	let at = index(out, 'counter burrow_engine_drops {');
	if (at >= 0) {
		let rest = substr(out, at);
		let end = index(rest, '}');
		let d = match((end >= 0) ? substr(rest, 0, end) : rest, /packets ([0-9]+)/);
		if (d)
			drops = int(d[1]);
	}
	return { present: true, epoch: epoch, drops: drops };
}

function epoch_in_kernel(epoch) {
	return epoch > 0 && io.nft([ 'list', 'counter', 'inet', 'burrow', 'burrow_epoch_' + epoch ], true).code == 0;
}

function load_batch(text) {
	if (!ensure_dir(TUNNEL_DIR, 0o710))
		return { code: -1, stdout: '', stderr: TUNNEL_DIR + ' cannot be created' };
	let tmp = TUNNEL_DIR + '/.batch.nft';
	if (!writefile(tmp, text)) {
		return { code: -1, stdout: '', stderr: 'the batch cannot be written' };
	}
	let r = io.nft([ '-f', tmp ]);
	unlink(tmp);
	return r;
}

function devs(claims) {
	return join(',', sort(map(claims || [], (c) => c.dev)));
}

// The device netifd's dump `data` shows network `net` up on (its L3
// device, or its device when it has none) when that is not `dev`; null when
// it shows the network on `dev`, down, not at all, or there is no dump.
function moved_off(data, net, dev) {
	for (let ifc in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : []))
		if (type(ifc) == 'object' && ifc.interface == net) {
			let on = ifc.l3_device || ifc.device;
			return (ifc.up === true && type(on) == 'string' && on != '' && on != dev) ? on : null;
		}
	return null;
}

// The process instances of the configuration, by name: their settings.
function process_instances(uci) {
	let out = {};
	for (let name in _common.list_instances(uci))
		if (_tunnel.is_process(uci, name))
			out[name] = _common.load_settings(uci, name);
	return out;
}

function owned(own, iface) {
	return type(own) == 'object' && iface != null && type(own[iface]) == 'object';
}

// Whether something of an engine under interface `iface` is listed by
// procd, or cannot be ruled out: procd was asked and did not answer.
function listed(pre, iface) {
	if (iface == null || !pre.asked)
		return false;
	return pre.list == null || (type(pre.list) == 'object' && pre.list[iface] != null);
}

// Whether a disabled or deleted instance (`prev` its published state, `s`
// its settings or null) still has something of its engine, or something of
// it cannot be ruled out: a stop debt, a recorded engine, an ownership
// record under the interface it ran on or the one it is configured with
// now, an ownership record file that cannot be read, or an engine procd
// lists under either interface. Until it has none, its claims stay.
function draining(own, prev, s, pre) {
	let ifs = [ prev.tun, s ? s.interface : null ];
	return !!(prev.stop_debt || type(prev.engine) == 'object' || pre.own_bad ||
		owned(own, ifs[0]) || owned(own, ifs[1]) || listed(pre, ifs[0]) || listed(pre, ifs[1]));
}

// What of engines the state records: a stop debt or an engine in pubstate
// `ps`, or an ownership record (or a record file that cannot be read).
function engine_traces(ps, own, own_bad) {
	if (own_bad || length(keys(own || {})))
		return true;
	for (let n, inst in ((type(ps.instances) == 'object') ? ps.instances : {}))
		if (type(inst) == 'object' && (type(inst.engine) == 'object' || inst.stop_debt != null))
			return true;
	return false;
}

// The ownership record: { own, bad }. A file that is there but cannot be
// read or parsed is bad: it is never overwritten, and nothing it may record
// is taken as gone.
function load_own() {
	let raw = readfile(TUNNELS);
	if (raw == null)
		return { own: {}, bad: stat(TUNNELS) != null };
	try {
		let v = json(raw);
		if (type(v) == 'object')
			return { own: v, bad: false };
	} catch (e) {
	}
	return { own: {}, bad: true };
}

// Why an ownership record file that cannot be read must be kept (something
// of an engine may be alive), or null when it can be set aside: procd
// answered (`pre`) and lists no engine, pubstate `ps` records no engine and
// no stop owed, and no process is or may be an engine.
function own_bad_keep_why(ps, pre) {
	if (!pre.asked || pre.list == null)
		return 'procd cannot be asked about the engines';
	if (type(pre.list) != 'object' || length(keys(pre.list)))
		return 'procd lists an engine';
	for (let n, inst in ((type(ps.instances) == 'object') ? ps.instances : {}))
		if (type(inst) == 'object' && (type(inst.engine) == 'object' || inst.stop_debt != null))
			return 'pubstate records an engine of ' + n;
	return E.alive_why();
}

// The generation an engine's command line runs (the configuration it is
// given), or null.
function gen_of(cmd) {
	for (let a in ((type(cmd) == 'array') ? cmd : [])) {
		let m = _common.one_line(a) ? match(a, /\/engine-([0-9a-f]{64})\.toml$/) : null;
		if (m)
			return m[1];
	}
	return null;
}

// How long an engine procd gave up on is not admitted again: 60 s after a
// give-up, doubling with each give-up within an hour of the one before, at
// most 30 min. The recovery (burrow.recover, process_down) runs the
// credential ladder meanwhile and lifts the wait once it has fetched new
// credentials (lift_backoff).
const GAVE_UP_FIRST_S = 60, GAVE_UP_MOST_S = 1800, GAVE_UP_SPAN_S = 3600;

// The wait after give-up number `n` (1 for the first).
function gave_up_wait(n) {
	let wait = GAVE_UP_FIRST_S;
	for (let i = 1; i < n && wait < GAVE_UP_MOST_S; i++)
		wait *= 2;
	return (wait > GAVE_UP_MOST_S) ? GAVE_UP_MOST_S : wait;
}

// 7. The engines: procd's burrow-engines service made to run exactly the
// admitted engines (`starts`: { <iface>: { instance, gen, argv, env } }).
//
//   * An engine procd lists, or pubstate records, whose generation is not
//     the admitted one (or that is not admitted at all) is stopped through
//     the stop protocol (burrow.engine stop): off the service, then every
//     process of it found and ended, then its files; a teardown (the
//     intent's) also deletes every configuration and, on a disable or
//     delete, the TUN, and the ownership record goes. A stop that cannot be
//     established is a stop debt: the instance's engine is not started
//     again while it lasts.
//   * Then the service is set to the admitted engines; one procd already
//     runs with the same command line is left as it runs.
//   * Then each admitted engine's process is checked once procd names its
//     pid and it has become the engine (await_exec: procd execs only after
//     it forked and dropped to the user): post_start (its uids, gids, groups
//     and capabilities); one that fails, or that exec'd something else, is
//     stopped at once and its generation refused. One that has not exec'd
//     when the wait ends (its bound, or the caller's deadline) is not
//     judged: it is left to procd, not recorded as the engine (nothing
//     admits it meanwhile), and the next publication looks at it again;
//     after UNJUDGED_MOST whole waits it is refused as well. One procd gave
//     up on (not running, no respawn) is backed off.
//
// How many whole waits a process that has not exec'd gets, one per
// publication, before its generation is refused.
const UNJUDGED_MOST = 4;

// Nothing is asked of procd on a router without process instances and
// without anything of an engine recorded. Returns { ok, why?, released }:
// `pre` is what procd was asked before the claims: { asked, list, own_bad }.
// released is true when a teardown finished (claims may go) or a stop debt
// was paid (the engine may be admitted again): the publication then makes
// one more pass.
function engines_phase(ps, procs, starts, own, mode, now, pre) {
	if (!pre.asked)
		return { ok: true, released: false };
	let list = pre.list;
	if (list == null)
		return { ok: false, why: 'procd could not be asked about the engines', released: false };
	let user = E.preflight(E.ENGINE_USER);
	let by_iface = {};
	for (let n, inst in ps.instances)
		if (_common.validate_interface(inst.tun))
			by_iface[inst.tun] = n;
	let own_dirty = false, released = false;
	// The TUNs deleted as owned though no record names them (below).
	let adopt = {};
	// A record file that cannot be read is never replaced.
	let save_own = function() {
		if (pre.own_bad)
			return false;
		own_dirty = false;
		return ensure_dir(STATE_DIR, 0o700) && save_json(TUNNELS, own);
	};
	let running = function(l, iface) {
		let i = (type(l) == 'object') ? l[iface] : null;
		return (type(i) == 'object') ? i : null;
	};
	// The engines that keep running as they are.
	let kept = {};
	let payload_of = function(set) {
		return E.service_payload(map(sort(keys(set)), (iface) => ({ name: iface, argv: set[iface].argv,
			env: set[iface].env, user: E.ENGINE_USER })));
	};
	let stop_one = function(iface, gen, teardown, keep) {
		let n = by_iface[iface];
		let inst = (n != null) ? ps.instances[n] : null;
		let sio = {
			mark_stopping: function() {
				own[iface] = { ...((type(own[iface]) == 'object') ? own[iface] : { iface: iface, kind: 'process',
					engine: 'trusttunnel', device: iface }), state: 'stopping' };
				return save_own();
			},
			drop_service: function() {
				let p = payload_of(kept);
				return p != null && io.service_set(p) === true;
			},
			procd_lists: function() {
				let l = io.service_list();
				return (l == null) ? null : (running(l, iface) != null);
			},
			now: io.mono_ms,
			sleep: io.sleep,
			kill: io.kill,
			delete_tun: io.delete_tun
		};
		let spec = { iface: iface, deadline_ms: io.stop_deadline_ms, teardown: teardown };
		if (gen != null)
			spec.gen = gen;
		else if (teardown == null)
			spec.teardown = 'clear';
		// The generation about to be admitted again keeps its configuration.
		if (gen != null && teardown == null && keep === true)
			spec.keep_file = true;
		if (spec.teardown == 'disable' || spec.teardown == 'delete')
			spec.tun = { dev: iface, owned: owned(own, iface) || adopt[iface] === true };
		let r = E.stop(spec, sio);
		if (r.debt != null) {
			_common.log(sprintf('%s: the engine could not be stopped: %s', iface, r.debt));
			if (inst)
				inst.stop_debt = r.debt;
			return false;
		}
		if (inst) {
			// A debt paid: the engine may be admitted again, in this
			// publication's second pass.
			if (inst.stop_debt != null)
				released = true;
			delete inst.stop_debt;
			delete inst.engine;
		}
		if (spec.teardown == 'disable' || spec.teardown == 'delete') {
			if (io.forget_tun(iface) !== true)
				_common.log(sprintf('%s: the rule of its address could not be taken out', iface));
			delete own[iface];
			released = true;
		} else if (type(own[iface]) == 'object') {
			own[iface].state = 'active';
		}
		own_dirty = true;
		return true;
	};
	// What must stop: an engine listed or recorded whose generation is not
	// the admitted one, or one with a stop still owed.
	let candidates = {};
	for (let iface in keys(list))
		if (_common.validate_interface(iface))
			candidates[iface] = true;
	for (let n, inst in ps.instances)
		if (_common.validate_interface(inst.tun) && (type(inst.engine) == 'object' || inst.stop_debt != null))
			candidates[inst.tun] = true;
	for (let iface, o in (own || {}))
		if (type(o) == 'object' && o.state == 'stopping' && _common.validate_interface(iface))
			candidates[iface] = true;
	// A process instance that is not admitted and whose intent asks for a
	// teardown (disabled, deleted, cleared, signed out, or changing its
	// account), with something of it left that no engine record names: a
	// configuration, its ownership record (an engine stopped earlier without
	// a teardown, its TUN already gone), or (disable, delete) the TUN of its
	// interface, the engine user's. Its engine may never have run: a Connect that failed
	// after the interface came up. That TUN is its own (the core made it,
	// for this interface: burrow.tun): deleted as an owned one.
	for (let n, s in procs) {
		let iface = (type(s) == 'object') ? _common.validate_interface(s.interface) : null;
		if (!iface || iface == '.' || iface == '..' || starts[iface] != null)
			continue;
		// An intent that is unknown asks for no teardown that is known: none
		// is carried out on it (an engine procd lists is still stopped).
		let ri = read_intent(iface);
		if (ri.state != 'valid')
			continue;
		let intent = ri.intent;
		if (intent.run !== false || index([ 'clear', 'disable', 'delete' ], intent.teardown) < 0)
			continue;
		let gone_tun = intent.teardown == 'disable' || intent.teardown == 'delete';
		let tun = (gone_tun && user.why == null) ? io.tun_state(iface, user.uid) : 'absent';
		if (gone_tun)
			adopt[iface] = true;
		if (!candidates[iface] && (E.has_configs(iface) !== false || owned(own, iface) || tun == null || tun == 'ours'))
			candidates[iface] = true;
	}
	let stops = [];
	for (let iface in sort(keys(candidates))) {
		let want = starts[iface];
		let r = running(list, iface);
		let n = by_iface[iface];
		let inst = (n != null) ? ps.instances[n] : null;
		let gen = (r != null) ? gen_of(r.command) : ((inst && type(inst.engine) == 'object') ? inst.engine.gen : null);
		if (want != null && gen == want.gen && !(inst && inst.stop_debt != null) && r != null) {
			kept[iface] = want;
			continue;
		}
		// Unknown: stopped without a teardown (none that is known is asked).
		let ri = read_intent(iface);
		let intent = (ri.state == 'valid') ? ri.intent : null;
		let teardown = (want == null && intent != null && intent.run === false && index([ 'clear', 'disable', 'delete' ],
			intent.teardown) >= 0) ? intent.teardown : null;
		push(stops, { iface: iface, gen: gen, teardown: teardown,
			keep: want != null && gen == want.gen && teardown == null });
	}
	let owed = {};
	for (let x in stops)
		if (!stop_one(x.iface, x.gen, x.teardown, x.keep))
			owed[x.iface] = true;
	// The admitted engines, but none with a stop owed, and none whose
	// configuration is no longer ready after the stops (not now).
	let final = { ...kept };
	let trouble = [];
	for (let iface, w in starts) {
		if (owed[iface] || kept[iface])
			continue;
		let why = E.config_ready(iface, w.gen, w.config_sha);
		if (why != null) {
			push(trouble, iface + ': not started, its configuration is not ready (' + why + ')');
			continue;
		}
		final[iface] = w;
	}
	if (length(keys(final)) != length(keys(kept)) || length(stops)) {
		let p = payload_of(final);
		let why = (p == null) ? ((user.why != null) ? 'the engine user fails its check: ' + user.why
			: 'the engines cannot be described to procd') : null;
		if (why == null && io.service_set(p) !== true)
			why = 'procd did not take the engines';
		if (why != null) {
			if (own_dirty)
				save_own();
			return { ok: false, why: why, released: released };
		}
	}
	if (mode == 'uninstall' && !length(keys(final)) && !length(keys(owed)) && length(keys(list)))
		io.service_delete();
	// Each admitted engine's process, checked once procd names it.
	let after = length(keys(final)) ? io.service_list() : {};
	if (after == null)
		push(trouble, 'procd could not be asked after the set: the engines are not checked');
	for (let iface in sort(keys(final))) {
		let want = final[iface], n = want.instance, inst = ps.instances[n];
		let i = running(after, iface);
		if (i == null)
			continue;
		if (i.running !== true && i.respawn == null) {
			let k = (type(inst.gave_up_at) == 'int' && now - inst.gave_up_at < GAVE_UP_SPAN_S &&
				type(inst.gave_ups) == 'int') ? inst.gave_ups + 1 : 1;
			inst.gave_up_at = now;
			// The generation procd gave up on: what the recovery may act on.
			inst.gave_up_gen = want.gen;
			inst.gave_ups = k;
			inst.backoff_until = now + gave_up_wait(k);
			_common.log(sprintf('%s: procd gave up on the engine; not started again for %d s', n, gave_up_wait(k)));
			continue;
		}
		if (type(i.pid) != 'int' || i.pid <= 0)
			continue;
		if (type(inst.engine) == 'object' && inst.engine.pid == i.pid && inst.engine.gen == want.gen)
			continue;
		// Judged once it is the engine: until procd's exec /proc shows procd.
		let ew = (user.why != null) ? { why: user.why } :
			E.exec_wait(i.pid, want.argv, { now: io.mono_ms, sleep: io.sleep });
		let why = ew.why;
		if (why != null && ew.unfinished === true) {
			let u = inst.unjudged;
			let waits = ((type(u) == 'object' && u.gen == want.gen && type(u.waits) == 'int') ? u.waits : 0) +
				((ew.full === true) ? 1 : 0);
			if (waits < UNJUDGED_MOST) {
				inst.unjudged = { gen: want.gen, pid: i.pid, why: why, waits: waits };
				_common.log(sprintf('%s: the engine is not judged yet: %s', n, why));
				push(trouble, iface + ': the engine is not judged yet (' + why + '); it is looked at again');
				continue;
			}
		}
		delete inst.unjudged;
		if (why == null)
			why = E.post_start(i.pid, { uid: user.uid, gid: user.gid });
		let id = (why == null) ? E.identity(i.pid) : null;
		if (why == null && id == null)
			why = 'the identity of process ' + i.pid + ' could not be read';
		if (why != null) {
			_common.log(sprintf('%s: the engine is refused after its start: %s', n, why));
			inst.refused = { gen: want.gen, why: why };
			delete final[iface];
			delete kept[iface];
			if (!stop_one(iface, want.gen, null))
				owed[iface] = true;
			continue;
		}
		// `since`: when it was first seen (wall clock); `restarts`: how
		// often a process of the same generation was seen replaced.
		let was = inst.engine;
		let same = type(was) == 'object' && was.gen == want.gen;
		inst.engine = { gen: want.gen, ...id, since: now,
			restarts: (same ? ((type(was.restarts) == 'int') ? was.restarts : 0) + ((was.pid != i.pid) ? 1 : 0) : 0) };
		own[iface] = { iface: iface, kind: 'process', engine: 'trusttunnel', device: iface, uid: user.uid,
			state: 'active' };
		own_dirty = true;
	}
	if (own_dirty && !save_own())
		return { ok: false, why: 'the ownership record could not be written', released: released };
	if (length(keys(owed)))
		unshift(trouble, 'a stop is owed for ' + join(', ', sort(keys(owed))));
	if (length(trouble))
		return { ok: false, why: join('; ', trouble), released: released };
	return { ok: true, released: released };
}

// What the engines phase said (`eng`), with `trouble` (a reason, or null)
// put first.
function with_trouble(eng, trouble) {
	if (trouble == null)
		return eng;
	return { ...eng, ok: false, why: (eng.ok === true) ? trouble : trouble + '; ' + eng.why };
}

// The devices the table in the kernel guards (its protected_devs), as the
// last safe claims of the enabled process instances whose configured
// networks sit on them: { instance: [ { net, dev } ] }. A state rebuilt
// (repair_pubstate) starts from these, so the publication's invariant keeps
// every binding guarded before guarded still, unless the kernel routes the
// router's own way out through its device, or netifd shows its network
// moved or deleted; a claim admission cannot give in that publication is
// then not left unguarded. Nothing at the removal of the package.
function kernel_bindings(uci, procs, mode) {
	let out = {};
	if (mode == 'uninstall')
		return out;
	let r = io.nft([ 'list', 'table', 'inet', 'burrow' ], true);
	let text = (r.code == 0) ? (r.stdout || '') : '';
	let at = index(text, 'set protected_devs {');
	if (at < 0)
		return out;
	// The set's block, then its elements: cut out line by line rather than
	// by one expression over line breaks (kernel_state).
	let block = substr(text, at);
	let end = index(block, '\n\t}');
	if (end >= 0)
		block = substr(block, 0, end);
	let els = index(block, 'elements = {');
	if (els < 0)
		return out;
	let seg = substr(block, els + 12);
	let close = index(seg, '}');
	if (close >= 0)
		seg = substr(seg, 0, close);
	let devs = {};
	for (let m in (match(seg, /"([^"]+)"/g) || []))
		devs[m[1]] = true;
	for (let n in sort(keys(procs))) {
		let s = procs[n];
		if (!s.enabled)
			continue;
		for (let net in (s.source_networks || [])) {
			let d = _routing.net_device(uci, net);
			if (d != null && devs[d]) {
				out[n] = out[n] || [];
				push(out[n], { net: net, dev: d });
			}
		}
	}
	return out;
}

// Publication state that is unknown (`rd`, read_pubstate) repaired: once
// nothing of an engine can be alive (procd asked and listing none, the
// ownership record readable, no process of the engine user that may be an
// engine), the file is set aside as .bad and the state starts again from
// what is observed: published (the table it may have loaded is looked for,
// then replaced or deleted), no engine recorded, and as claims the bindings
// that table guards (kernel_bindings). The
// configuration's instances are then admitted again and activated anew.
// While something of an engine may be alive, the engines procd runs are
// stopped first, without touching the table that guards their claims, and
// the state is kept until none is. { ps } or { error }.
function repair_pubstate(uci, rd, procs, own, own_trouble, mode, now, pre) {
	if (own_trouble != null)
		return { error: rd.why + ', and ' + own_trouble };
	let keep_why = function() {
		let why = own_bad_keep_why({ instances: {} }, pre);
		// No process of the engine user may be an engine: one of another uid
		// still may be (the user removed and added again under a new uid
		// while an engine of its old one runs), so /proc is read without the
		// uid as well. The engine user failing its check where no process
		// instance is configured and no ownership record names a tunnel: its
		// uid tells no process apart, so the same look decides. Nothing of an
		// engine is ours only once no process at all runs an engine's
		// configuration (or cannot be read). Only the decision is widened:
		// nothing is signalled on its account.
		if (why == null || (index(why, 'the engine user fails its check') == 0 && !length(keys(procs)) &&
		    !length(keys(own))))
			why = E.named_why();
		return why;
	};
	let why = keep_why();
	if (why != null && pre.asked && type(pre.list) == 'object') {
		let eng = engines_phase({ instances: {} }, procs, {}, own, mode, now, pre);
		pre.list = io.service_list();
		why = (eng.ok === true) ? keep_why() : 'its engines could not be stopped: ' + eng.why;
	}
	if (why != null)
		return { error: rd.why + ', and ' + why + ': it is kept, and nothing is published until it can be repaired' };
	let aside = PUBSTATE + '.bad';
	if (!rename(PUBSTATE, aside))
		return { error: rd.why + ', and it cannot be set aside' };
	let ps = { instances: {}, epoch: 0, published: true };
	let seed = kernel_bindings(uci, procs, mode);
	for (let n, claims in seed)
		ps.instances[n] = { tun: procs[n].interface, last_safe_claims: claims };
	if (!ensure_dir(TUNNEL_DIR, 0o710) || !save_json(PUBSTATE, ps)) {
		rename(aside, PUBSTATE);
		return { error: rd.why + ', and a new state cannot be written in its place' };
	}
	_common.log(rd.why + ': nothing of an engine is alive, so it is set aside as ' + aside + ' and rebuilt' +
		(length(seed) ? ', the devices the table in the kernel guards kept guarded' : ''));
	return { ps: ps };
}

// Declared here, defined after publish_locked, which it calls again.
let finish;

// One publication. `opts.caller` names the instance that asked (for the
// log only: the publication is the same whoever asks). Returns { ok, mode,
// loaded: 'full'|'fallback'|'noop'|'deleted'|'none', epoch, error? }.
function publish_locked(mode, opts) {
	// The package is being removed: whoever asks while the removal runs
	// (the hotplug hook's update when netifd sends a stopped tunnel's
	// ifdown), or after it has ended well and before the package manager
	// has deleted the hook (an interface event in between, or the removal's
	// own event when the hotplug scripts ahead of the hook are slow), the
	// publication is the removal's. Nothing is claimed again and no engine
	// admitted; what is still claimed is released once its engine is gone,
	// as on uninstall, and the table goes with it.
	// A removal that is pending (it failed, or the router rebooted before
	// it was retried: no end recorded, its process gone) holds instead: what is configured
	// stays guarded, at boot as at an interface event, and no engine is
	// admitted (one still running is stopped). Its last step, once the
	// configuration is taken back, is the removal's own (uninstall_last).
	// The mark is looked at once: a service start that lifts it between two
	// looks would otherwise make this one publication the removal's on a
	// package that is kept.
	let pending_removal = false;
	let removal = (mode != 'uninstall') ? io.removal_state() : null;
	if (removal == 'pending')
		pending_removal = true;
	else if (removal != null)
		mode = 'uninstall';
	let uci = cursor();
	// Unknown state is repaired below (repair_pubstate), never read as none.
	let rd = read_pubstate();
	let ps = (rd.state == 'valid') ? rd.ps : { instances: {} };
	if (type(ps.epoch) != 'int')
		ps.epoch = 0;
	let ol = load_own();
	let own = ol.own;
	let procs = process_instances(uci);
	let uid = io.uid();
	let now = io.now();
	// procd is asked what it runs before the claims are decided, so that a
	// disabled instance whose engine procd still runs keeps its claims; it
	// is not asked at all on a router with no process instance and nothing
	// of an engine recorded.
	let pre = { asked: false, list: null, own_bad: ol.bad };
	if (length(keys(procs)) || engine_traces(ps, own, ol.bad) || rd.state == 'unknown') {
		pre.asked = true;
		pre.list = io.service_list();
	}
	// An ownership record that cannot be read: set aside once nothing of an
	// engine can be alive, kept (and named as the reason) until then.
	let own_trouble = null;
	if (ol.bad) {
		let keep = own_bad_keep_why(ps, pre);
		if (keep == null && rename(TUNNELS, TUNNELS + '.bad')) {
			_common.log('the ownership record ' + TUNNELS + ' could not be read and nothing of an engine is alive: ' +
				'set aside as ' + TUNNELS + '.bad');
			ol = { own: {}, bad: false };
			own = ol.own;
			pre.own_bad = false;
			delete ps.own_bad;
			delete ps.own_bad_at;
			delete ps.own_bad_slow;
		} else {
			if (keep == null)
				keep = 'it cannot be set aside';
			own_trouble = 'the ownership record ' + TUNNELS + ' cannot be read and ' + keep +
				': it is kept, and no engine is admitted';
			if (ps.own_bad != own_trouble)
				_common.log(own_trouble);
			ps.own_bad = own_trouble;
			// Kept only because the engine user fails its check: a cause
			// that does not pass on its own, so the tick asks again at a
			// slower pace (engines_recorded).
			ps.own_bad_at = now;
			ps.own_bad_slow = (index(keep, 'the engine user fails its check') == 0);
		}
	} else {
		delete ps.own_bad;
		delete ps.own_bad_at;
		delete ps.own_bad_slow;
	}
	if (rd.state == 'unknown') {
		let rp = repair_pubstate(uci, rd, procs, own, own_trouble, mode, now, pre);
		if (rp.error != null) {
			_common.log(rp.error);
			return { ok: false, mode: mode, loaded: 'none', epoch: 0, error: rp.error };
		}
		ps = rp.ps;
	}

	// 2. Claims.
	let names = sort(keys({ ...ps.instances, ...procs }));
	let need_dump = false;
	for (let n in names)
		if (mode != 'uninstall' && procs[n] && procs[n].enabled && length(procs[n].source_networks))
			need_dump = true;
	let data = need_dump ? io.netifd_dump() : null;
	// At boot, before netifd has answered (and before the bridges exist),
	// claims are admitted from the configuration alone and published in the
	// minimal, cut-off form; the next publication with netifd's answer
	// admits them in full.
	let cold = (mode == 'boot' && need_dump && data == null);
	// What each instance can still hold after this publication, of what it
	// holds now, decided before any admission so that the order instances
	// are visited in does not matter: an enabled one, its bindings of the
	// networks it still lists; one disabled or deleted whose engine is not
	// gone yet, all of them (it keeps guarding them); one released in full
	// now, nothing. A network handed from one instance to another in one
	// commit is then admitted for the new one in the same publication, or
	// stays with the old one until it drains; never neither.
	let held = {};
	for (let n in names) {
		let prev = ps.instances[n] || {};
		let last = (type(prev.last_safe_claims) == 'array') ? prev.last_safe_claims : [];
		let s = procs[n];
		if (mode != 'uninstall' && s && s.enabled)
			held[n] = map(filter(last, (c) => index(s.source_networks || [], c.net) >= 0), (c) => c.dev);
		else if (draining(own, prev, s, pre))
			held[n] = map(last, (c) => c.dev);
	}
	let instances = {};
	for (let n in names) {
		let prev = ps.instances[n] || {};
		let last = (type(prev.last_safe_claims) == 'array') ? prev.last_safe_claims : [];
		let s = procs[n];
		let inst = { ...prev };
		if (mode != 'uninstall' && s && s.enabled) {
			inst.tun = s.interface;
			let published = {};
			for (let o, devs_o in held)
				if (o != n)
					published[o] = devs_o;
			let adm = length(s.source_networks)
				? _routing.claim_admission(uci, n, s.source_networks,
					{ data: data, published: published, config_only: cold })
				: { admitted: [], refused: [] };
			// Fresh: what admission gives now. What was guarded before and
			// is not given again is the invariant pass's (below).
			inst.last_safe_claims = map(adm.admitted, (a) => ({ net: a.net, dev: a.device }));
			inst.claim_refused = adm.refused;
			instances[n] = inst;
			continue;
		}
		// Disabled, deleted, or the package is being removed: released once
		// nothing of the engine is left, under the interface it ran on as
		// well as under the one it is configured with now.
		if (inst.tun == null && s)
			inst.tun = s.interface;
		if (draining(own, prev, s, pre)) {
			instances[n] = inst;
			continue;
		}
		if (length(last))
			_common.log(sprintf('%s: its protected networks are released', n));
	}

	// The invariant: a (network, device) binding guarded when this
	// publication started is guarded when it ends, unless
	//   (a) the kernel routes the router's own way out through the device
	//       (routing.kernel_way_out);
	//   (b) netifd shows the network up on another device (a move that has
	//       been applied);
	//   (c) no enabled instance lists the network any more (the user
	//       released it, or its last owner is released in full);
	//   (d) an instance that is still draining holds the device (it guards
	//       it anyway).
	//   (e) the network is deleted and netifd no longer has it.
	// Every other binding nothing guards now is attached to an enabled
	// instance that lists the network: the one it was bound to, else the
	// first by name. (Had admission given the network to an instance, that
	// one would be the only one listing it: two instances listing one
	// network are both refused.) This one pass covers a refused claim, a
	// move not yet applied, and a network handed between instances, in any
	// combination.
	//
	// Configuration alone never drops a binding. The costs: when the guest
	// is turned into the way out, traffic routed there is cut between
	// netifd installing that route and the next publication, which then
	// withdraws; and a configuration that sends only the household's
	// forwarded traffic through the guest by a policy rule, the router's own
	// traffic elsewhere, keeps the guard and has that traffic cut for as
	// long as it stays so (an outage, never a leak). A guard removed on a
	// configuration that is not in effect would leak the guest.
	let guarded = function(dev) {
		for (let o, oi in instances)
			for (let c in (oi.last_safe_claims || []))
				if (c.dev == dev)
					return o;
		return null;
	};
	for (let o in sort(keys(ps.instances))) {
		let op = ps.instances[o];
		for (let c in ((type(op.last_safe_claims) == 'array') ? op.last_safe_claims : [])) {
			if (type(c) != 'object' || guarded(c.dev) != null)
				continue;
			let listing = filter(sort(keys(instances)), (x) => mode != 'uninstall' && procs[x] && procs[x].enabled &&
				index(procs[x].source_networks || [], c.net) >= 0);
			if (!length(listing))
				continue;
			// (e) The network is gone: deleted from the configuration, and
			// the deletion applied (netifd answered and has no interface of
			// that name). While netifd still has it, or has not answered,
			// its clients may still be on the device.
			if (uci.get('network', c.net) != 'interface' && type(data) == 'object' &&
			    type(data.interface) == 'array' &&
			    !length(filter(data.interface, (x) => type(x) == 'object' && x.interface == c.net))) {
				_common.log(sprintf('%s: the claim of %s on %s is released: the network is deleted', o, c.net, c.dev));
				continue;
			}
			let ev = _routing.kernel_way_out(c.dev);
			if (ev != null) {
				_common.log(sprintf('%s: the claim of %s on %s is dropped: %s', o, c.net, c.dev, ev));
				continue;
			}
			let now_on = moved_off(data, c.net, c.dev);
			if (now_on != null) {
				_common.log(sprintf('%s: the claim of %s on %s is released: netifd shows the network on %s', o,
					c.net, c.dev, now_on));
				continue;
			}
			let to = (index(listing, o) >= 0) ? o : listing[0];
			push(instances[to].last_safe_claims, { net: c.net, dev: c.dev });
			_common.log(sprintf('%s: %s on %s stays guarded%s: %s', to, c.net, c.dev,
				(to == o) ? '' : ' (it was ' + o + '\'s)',
				(data == null) ? 'netifd has not answered'
					: 'the router\'s own traffic does not leave through it, and netifd does not show the network on ' +
					  'another device'));
		}
	}
	// Activation is of a mapping: these devices into this tunnel.
	for (let n, inst in instances) {
		let prev = ps.instances[n] || {};
		if (!(mode != 'uninstall' && procs[n] && procs[n].enabled))
			continue;
		let last = (type(prev.last_safe_claims) == 'array') ? prev.last_safe_claims : [];
		if (devs(inst.last_safe_claims) + '>' + inst.tun != devs(last) + '>' + prev.tun)
			delete inst.activated_epoch;
	}

	// 3. Engines and the claims to publish. An engine is admitted with its
	// configuration ready (the intent's generation, written as write_config
	// leaves it, with the intent's hash), and not a generation refused after
	// an earlier start.
	let claims = [], engines = [], starts = {}, uplink_devs = [];
	for (let n in sort(keys(instances))) {
		let inst = instances[n];
		let iface = _common.validate_interface(inst.tun);
		if (!iface)
			continue;
		// An intent that is absent or unknown runs nothing: the engine is not
		// admitted (its claims are still published, and guarded).
		let ri = read_intent(iface);
		let intent = (ri.state == 'valid') ? ri.intent : { run: null };
		let s = procs[n];
		// Committed: the network may forward into its tunnel.
		let committed = mode != 'uninstall' && !pending_removal && s != null && s.enabled === true &&
			type(inst.activated_epoch) == 'int';
		// The instance's VPN DNS is off: its networks' DNS is not touched,
		// in every state: running, stopped with its claims held, or with no
		// intent at all. Read from the setting while the instance is
		// configured (an intent to stop does not carry it), from the intent
		// once it is not.
		let dns_off = (s != null) ? _tunnel.dns_off(s) : (intent.dns === 'off');
		for (let c in (inst.last_safe_claims || []))
			push(claims, dns_off ? { instance: n, dev: c.dev, tun: iface, dns4: null, dns_off: true, committed: committed }
				: { instance: n, dev: c.dev, tun: iface, dns4: intent.dns4, committed: committed });
		if (_common.validate_device(intent.bound_if))
			push(uplink_devs, intent.bound_if);
		for (let x in ((type(intent.envelope) == 'array') ? intent.envelope : []))
			if (type(x) == 'object' && _common.validate_device(x.dev))
				push(uplink_devs, x.dev);
		let admit = mode != 'uninstall' && !pending_removal && s && s.enabled && intent.run === true && !inst.stop_debt && !ol.bad &&
			!(type(inst.backoff_until) == 'int' && inst.backoff_until > now) && uid != null &&
			length(inst.last_safe_claims || []) && type(inst.activated_epoch) == 'int' &&
			type(intent.endpoint) == 'object' && type(intent.envelope) == 'array' &&
			E.is_gen(intent.gen) && type(intent.argv) == 'array' &&
			!(type(inst.refused) == 'object' && inst.refused.gen == intent.gen) &&
			E.config_ready(iface, intent.gen, intent.config_sha) == null;
		if (admit) {
			push(engines, { instance: n, bound_if: intent.bound_if,
				endpoints: [ { addr: intent.endpoint.addr, port: intent.endpoint.port } ], envelope: intent.envelope });
			starts[iface] = { instance: n, gen: intent.gen, argv: intent.argv, config_sha: intent.config_sha,
				env: (type(intent.env) == 'object') ? intent.env : {} };
		}
	}

	ps.instances = instances;
	// The router's local networks, with netifd's answer: a protected network
	// forwards to and from them as a WireGuard instance's network does.
	// Without it (boot, before netifd answers) there are none, and the
	// claims are cut off anyway.
	let locals = (length(claims) && data != null && !cold) ? io.locals(uci, data, uplink_devs) : [];
	// The protected networks' own prefixes, from the same answer: a refusal
	// is answered only to a source of its own network, and the router's own
	// packets into one leave only by its device (burrow.guards). Without it
	// nothing is answered, and nothing needs checking.
	let claimed = [];
	for (let n in sort(keys(instances)))
		for (let c in (instances[n].last_safe_claims || []))
			push(claimed, c);
	let nets = (length(claims) && data != null && !cold) ? G.claimed_nets(claimed, data) : [];
	let model = { uid: uid, claims: claims, engines: engines,
		locals: (type(locals) == 'array') ? locals : [], nets: nets };
	let snapshot = sprintf('%J', model);

	// 4. Nothing to publish.
	if (!length(claims) && !length(engines)) {
		let loaded = 'none';
		// Only a table this publisher may have loaded is looked for: a
		// router that never had a process tunnel never sees an nft command.
		if (ps.published) {
			let k = kernel_state();
			if (k.present) {
				let r = io.nft([ 'delete', 'table', 'inet', 'burrow' ]);
				if (r.code != 0)
					return { ok: false, mode: mode, loaded: 'none', epoch: ps.epoch,
						error: 'the guard table could not be deleted: ' + trim(r.stderr || r.stdout || '') };
				ps.drops_total = (ps.drops_total || 0) + k.drops;
				loaded = 'deleted';
			}
		}
		ps.published = false;
		delete ps.snapshot;
		delete ps.degraded;
		let eng = with_trouble(engines_phase(ps, procs, {}, own, mode, now, pre), own_trouble);
		// A router that never had a process tunnel gets nothing written; a
		// state that is there is kept up to date.
		if ((rd.state != 'absent' || length(keys(ps.instances)) || ps.epoch || loaded != 'none') &&
		    ensure_dir(TUNNEL_DIR, 0o710))
			save_json(PUBSTATE, ps);
		return finish({ ok: true, mode: mode, loaded: loaded, epoch: ps.epoch }, eng, opts);
	}

	if (mode != 'boot' && ps.published && !ps.degraded && ps.snapshot == snapshot && epoch_in_kernel(ps.epoch)) {
		let eng = with_trouble(engines_phase(ps, procs, starts, own, mode, now, pre), own_trouble);
		save_json(PUBSTATE, ps);
		return finish({ ok: true, mode: mode, loaded: 'noop', epoch: ps.epoch }, eng, opts);
	}

	// 5. Load. Marked as published before the load, so that a publication
	// stopped right after it still knows there is a table to look for.
	if (!ps.published) {
		ps.published = true;
		if (!ensure_dir(TUNNEL_DIR, 0o710) || !save_json(PUBSTATE, ps))
			return { ok: false, mode: mode, loaded: 'none', epoch: ps.epoch,
				error: 'pubstate cannot be written, so nothing is loaded' };
	}
	let k = kernel_state();
	let epoch = ((k.epoch > ps.epoch) ? k.epoch : ps.epoch) + 1;
	model.epoch = epoch;
	let batch = cold ? null : G.render(model);
	let problems = cold ? [] : G.check(batch, model);
	let loaded = 'full';
	let r = null;
	if (length(problems)) {
		_common.log('the guard table was not loaded, it breaks a rule: ' + problems[0]);
	} else if (!cold) {
		r = load_batch(batch);
	}
	if (r == null || r.code != 0) {
		if (r != null)
			_common.log('the guard table did not load (' + trim(r.stderr || r.stdout || '') +
				'); loading the minimal one');
		batch = G.render_fallback(model);
		loaded = cold ? 'boot' : 'fallback';
		r = (batch != null && !length(G.check(batch, model))) ? load_batch(batch)
			: { code: -1, stderr: 'no minimal table' };
		if (r.code != 0)
			return { ok: false, mode: mode, loaded: 'none', epoch: ps.epoch,
				error: 'no guard table could be loaded: ' + trim(r.stderr || r.stdout || '') };
	}
	if (type(io.after_apply) == 'function')
		io.after_apply();

	// 6. Persist.
	ps.epoch = epoch;
	ps.published = true;
	ps.snapshot = snapshot;
	ps.hash = G.fnv(snapshot);
	ps.degraded = (loaded != 'full');
	ps.drops_total = (ps.drops_total || 0) + k.drops;
	if (!save_json(PUBSTATE, ps))
		_common.log('the guard table is loaded, but pubstate could not be written');
	if (ensure_dir(STATE_DIR, 0o700) && ensure_dir(NFT_DIR, 0o700))
		_common.atomic_write(NFT_COPY, batch, 0o600);
	if (opts && opts.caller)
		_common.log(sprintf('guard table epoch %d published (%s, asked by %s)', epoch, loaded, opts.caller));
	// A minimal table admits no engine.
	let eng = with_trouble(engines_phase(ps, procs, (loaded == 'full') ? starts : {}, own, mode, now, pre), own_trouble);
	save_json(PUBSTATE, ps);
	return finish({ ok: true, mode: mode, loaded: loaded, epoch: epoch }, eng, opts);
}

// A publication's answer with what the engines phase said: the engines'
// trouble (`engines`, a reason) does not undo the table, which is loaded.
// A teardown that finished asks for one more pass, so that the claims it
// held go in the same publication.
finish = function(res, eng, opts) {
	if (eng.ok !== true)
		res.engines = eng.why;
	if (eng.released === true && !(opts && opts.again))
		return publish_locked(res.mode, { ...(opts || {}), again: true });
	return res;
};

function publish(mode, opts) {
	if (index([ 'boot', 'update', 'uninstall' ], mode) < 0)
		return { ok: false, mode: mode, error: 'unknown mode' };
	// The private directory (burrow.common private_dir), beside the tunnel
	// directory: made, root's, before procd is set to run any engine, so no
	// engine can be first at its name. Its lock is there.
	let pd = _common.private_dir();
	if (pd.why != null)
		return { ok: false, mode: mode, error: 'the private directory cannot be used: ' + pd.why };
	let lock = null;
	for (let waited = 0; waited < LOCK_WAIT_MS && !lock; waited += 20) {
		lock = _common.acquire_owned_lock(LOCK);
		if (!lock)
			sleep(20);
	}
	if (!lock)
		return { ok: false, mode: mode, error: 'another publication holds the lock' };
	return _common.holding(lock, function() {
		return publish_locked(mode, opts);
	});
}

// The activation commit (burrow.activation): records `epoch` as instance
// `name`'s activated_epoch, under the publication lock, only if its claims
// are still `claims` on tunnel `tun` and the publication of `epoch` is the
// one in pubstate and in the kernel; then, under the same lock, publishes:
// the claims are committed, their network may forward into its tunnel, and
// its engine may be admitted. { ok, publication } or { ok: false, why }.
function commit_activation(name, claims, tun, epoch) {
	let lock = null;
	for (let waited = 0; waited < LOCK_WAIT_MS && !lock; waited += 20) {
		lock = _common.acquire_owned_lock(LOCK);
		if (!lock && _common.lock_refused() != null)
			return { ok: false, why: 'the private directory cannot be used: ' + _common.lock_refused() };
		if (!lock)
			sleep(20);
	}
	if (!lock)
		return { ok: false, why: 'another publication holds the lock' };
	return _common.holding(lock, function() {
		if (io.uninstalling())
			return { ok: false, why: 'the package is being removed' };
		let rd = read_pubstate();
		if (rd.state == 'unknown')
			return { ok: false, why: rd.why };
		let ps = rd.ps;
		let inst = (ps != null) ? ps.instances[name] : null;
		if (inst == null)
			return { ok: false, why: 'the instance has no published state' };
		if (inst.tun != tun || devs(inst.last_safe_claims) != devs(claims) || !length(claims))
			return { ok: false, why: 'the claims changed while they were checked' };
		if (ps.epoch !== epoch || !epoch_in_kernel(epoch))
			return { ok: false, why: 'the publication changed while the claims were checked' };
		inst.activated_epoch = epoch;
		if (!save_json(PUBSTATE, ps))
			return { ok: false, why: 'pubstate cannot be written' };
		return { ok: true, publication: publish_locked('update', { caller: 'activation of ' + name }) };
	});
}

// Runs `fn` under the publication lock, waiting for it at most `wait_ms`
// (and never past the deadline in force): { held: true, value } or
// { held: false } when it could not be taken. For what must not interleave
// with a publication (the recovery's check of the engine and its signal).
// `fn` must not publish: the lock is not taken twice.
function under_lock(fn, wait_ms) {
	let lock = null;
	for (let waited = 0; !lock; waited += 20) {
		lock = _common.acquire_owned_lock(LOCK);
		if (lock || waited >= wait_ms || _common.expired() || _common.lock_refused() != null)
			break;
		sleep(20);
	}
	let refused = lock ? null : _common.lock_refused();
	if (refused != null)
		return { held: false, why: 'the private directory cannot be used: ' + refused };
	if (!lock)
		return { held: false };
	return { held: true, value: _common.holding(lock, fn) };
}

// Lifts the gave-up backoff of instance `name` (the recovery fetched new
// credentials: the engine may start again at once). Under the publication
// lock; the give-ups counted stay. Bool: whether nothing holds it back now.
function lift_backoff(name) {
	let lock = null;
	for (let waited = 0; waited < LOCK_WAIT_MS && !lock; waited += 20) {
		lock = _common.acquire_owned_lock(LOCK);
		// Never past the deadline in force (the recovery runs in a job of
		// the daemon's tick), and not while no lock can be had at all.
		if (!lock && (_common.expired() || _common.lock_refused() != null))
			break;
		if (!lock)
			sleep(20);
	}
	if (!lock)
		return false;
	return _common.holding(lock, function() {
		// Unknown state holds nothing back that is known: not lifted.
		let rd = read_pubstate();
		if (rd.state == 'unknown')
			return false;
		let inst = (rd.state == 'valid') ? rd.ps.instances[name] : null;
		if (inst == null || inst.backoff_until == null)
			return true;
		let ps = rd.ps;
		delete inst.backoff_until;
		return save_json(PUBSTATE, ps);
	});
}

// How often the tick publishes for an unreadable ownership record alone,
// when it is kept only because the engine user fails its check.
const OWN_BAD_SLOW_S = 300;

// Whether anything of an engine is recorded: a stop debt or an engine in
// pubstate, or an ownership record (or a record file that cannot be read).
// A record that cannot be read, kept only because the engine user fails
// its check and with nothing else recorded, counts once per OWN_BAD_SLOW_S
// after the publication that kept it. Reads two files and nothing else:
// the daemon's tick asks it.
function engines_recorded() {
	let ol = load_own();
	// Unknown state owes the publication that repairs it.
	let rd = read_pubstate();
	if (rd.state == 'unknown')
		return true;
	let ps = (rd.state == 'valid') ? rd.ps : { instances: {} };
	if (ol.bad && ps.own_bad_slow === true && type(ps.own_bad_at) == 'int' && !engine_traces(ps, ol.own, false)) {
		let t = io.now();
		if (type(t) == 'int' && t >= ps.own_bad_at && t - ps.own_bad_at < OWN_BAD_SLOW_S)
			return false;
	}
	return engine_traces(ps, ol.own, ol.bad);
}

return { io, UNJUDGED_MOST, publish, commit_activation, lift_backoff, under_lock, LOCK, engines_recorded, gave_up_wait, PUBSTATE, TUNNELS, NFT_COPY,
	read_pubstate, pub_instance, PUB_UNKNOWN, read_intent,
	TUNNEL_DIR, OWN_BAD_SLOW_S, GAVE_UP_FIRST_S, GAVE_UP_MOST_S, GAVE_UP_SPAN_S };
