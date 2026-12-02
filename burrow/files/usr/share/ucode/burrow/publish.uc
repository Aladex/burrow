// SPDX-License-Identifier: MIT
// The publisher: the only writer and the only loader of `table inet burrow`
// (burrow.guards renders it), and the only writer of the state that says
// what is published (pubstate.json).
//
// publish(mode), mode 'boot', 'update' or 'uninstall', under one lock that
// nothing else is taken inside of (no provider call, no network, no other
// lock), in this order:
//
//   1. Inputs: the committed configuration, every process instance's
//      intent.json, pubstate.json and the ownership record tunnels.json.
//   2. Claims: every enabled process instance's source networks go through
//      claim admission (burrow.routing claim_admission). An admitted claim
//      replaces the instance's last safe one; a refused one is recorded in
//      claim_refused, and what it guarded is kept by the invariant below. A claim whose
//      mapping changed loses its activation. A disabled or deleted instance,
//      and every instance on uninstall, is released once nothing of its
//      engine is left: no stop debt, no ownership record.
//   3. Engines: an instance's engine is admitted only with an intent to
//      run, no stop debt, no backoff, a known engine uid and activated
//      claims.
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
//
// The engines' procd service and the stop protocol are not here yet; no
// engine is ever started by this module.
//
// BURROW_TUNNEL_DIR and BURROW_STATE_DIR relocate /tmp/burrow-tunnel and
// /etc/burrow for the offline suite; BURROW_TEST_ROOT relocates
// /etc/passwd. Nothing on a router sets them.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, writefile, mkdir, chmod, stat, unlink } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const _tunnel = require('burrow.tunnel');
const _routing = require('burrow.routing');
const G = require('burrow.guards');

const TUNNEL_DIR = getenv('BURROW_TUNNEL_DIR') || '/tmp/burrow-tunnel';
const STATE_DIR = getenv('BURROW_STATE_DIR') || '/etc/burrow';
const PUBSTATE = TUNNEL_DIR + '/pubstate.json';
const TUNNELS = STATE_DIR + '/tunnels.json';
const NFT_DIR = STATE_DIR + '/nft';
const NFT_COPY = NFT_DIR + '/burrow.nft';
const LOCK = _common.RUN_DIR + '/burrow_tunnel_publish.lock';
const ENGINE_USER = 'burrowtun';
const LOCK_WAIT_MS = 30000;

const io = {
	// nft with `args`; { code, stdout }.
	nft: function(args) {
		return _common.run([ 'nft', ...args ]);
	},
	netifd_dump: function() {
		return _routing.netifd_dump();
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
	// Called right after a batch was applied, before anything is persisted:
	// the tests stop a publication there.
	after_apply: null
};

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
	let r = io.nft([ 'list', 'table', 'inet', 'burrow' ]);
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
	return epoch > 0 && io.nft([ 'list', 'counter', 'inet', 'burrow', 'burrow_epoch_' + epoch ]).code == 0;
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

// Whether a disabled or deleted instance (`prev` its published state, `s`
// its settings or null) still has something of its engine: a stop debt, or
// an ownership record under the interface it ran on or the one it is
// configured with now. Until it has none, its claims stay.
function draining(own, prev, s) {
	return !!(prev.stop_debt || owned(own, prev.tun) || (s && owned(own, s.interface)));
}

// One publication. `opts.caller` names the instance that asked (for the
// log only: the publication is the same whoever asks). Returns { ok, mode,
// loaded: 'full'|'fallback'|'noop'|'deleted'|'none', epoch, error? }.
function publish_locked(mode, opts) {
	let uci = cursor();
	let ps = load_json(PUBSTATE) || {};
	if (type(ps.instances) != 'object')
		ps.instances = {};
	if (type(ps.epoch) != 'int')
		ps.epoch = 0;
	let own = load_json(TUNNELS) || {};
	let procs = process_instances(uci);
	let uid = io.uid();
	let now = io.now();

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
		else if (draining(own, prev, s))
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
		if (draining(own, prev, s)) {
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

	// 3. Engines and the claims to publish.
	let claims = [], engines = [];
	for (let n in sort(keys(instances))) {
		let inst = instances[n];
		let iface = _common.validate_interface(inst.tun);
		if (!iface)
			continue;
		let intent = load_json(TUNNEL_DIR + '/' + iface + '/intent.json') || {};
		for (let c in (inst.last_safe_claims || []))
			push(claims, { instance: n, dev: c.dev, tun: iface, dns4: intent.dns4 });
		let s = procs[n];
		let admit = mode != 'uninstall' && s && s.enabled && intent.run === true && !inst.stop_debt &&
			!(type(inst.backoff_until) == 'int' && inst.backoff_until > now) && uid != null &&
			length(inst.last_safe_claims || []) && type(inst.activated_epoch) == 'int' &&
			type(intent.endpoint) == 'object' && type(intent.envelope) == 'array';
		if (admit)
			push(engines, { instance: n, bound_if: intent.bound_if,
				endpoints: [ { addr: intent.endpoint.addr, port: intent.endpoint.port } ], envelope: intent.envelope });
	}

	ps.instances = instances;
	let model = { uid: uid, claims: claims, engines: engines };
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
		if (ensure_dir(TUNNEL_DIR, 0o710))
			save_json(PUBSTATE, ps);
		return { ok: true, mode: mode, loaded: loaded, epoch: ps.epoch };
	}

	if (mode != 'boot' && ps.published && !ps.degraded && ps.snapshot == snapshot && epoch_in_kernel(ps.epoch)) {
		save_json(PUBSTATE, ps);
		return { ok: true, mode: mode, loaded: 'noop', epoch: ps.epoch };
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
	return { ok: true, mode: mode, loaded: loaded, epoch: epoch };
}

function publish(mode, opts) {
	if (index([ 'boot', 'update', 'uninstall' ], mode) < 0)
		return { ok: false, mode: mode, error: 'unknown mode' };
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

return { io, publish, PUBSTATE, TUNNELS, NFT_COPY, TUNNEL_DIR };
