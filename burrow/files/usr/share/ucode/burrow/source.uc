// SPDX-License-Identifier: MIT
// `table inet burrow_source`: nothing leaves a WireGuard tunnel of burrow's
// with a source that is not one of the tunnel's own addresses.
//
// The firewall's masquerading is not enough for that. NAT is decided once for
// each flow, by its first packet, and a flow that was there before the tunnel
// keeps what was decided on the WAN. On a WAN without NAT on the router
// (DS-Lite: fw4 has an accept for it in srcnat) that is none, so once the
// default route moves into the tunnel such a flow sends the LAN client's own
// address into it; on a WAN with a fixed source NAT it sends the WAN's. Only a
// masqueraded flow is ended by the kernel itself when its device changes
// (nf_nat_core.c nf_nat_oif_changed). A provider's server that takes the
// client's inner address from the first packet it sees then answers everything
// to an address nobody has, for as long as the connection lasts.
//
// So the address a packet leaves with is compared with the interface's own
// twice:
//
//   forward   for flows that have their conntrack entry, before fw4's forward
//             chain: a flow that is offloaded there never comes past
//             postrouting again. Its NAT is known by then: the address it
//             leaves with is what its answers are sent to, and for the answers
//             of a flow that came in, what that flow was sent to first;
//   leaving   for everything, the router's own packets included, after NAT.
//
// What is refused is dropped, and the far address of a flow that has an entry
// is kept in left4 or left6. The flow's own packets would keep the entry alive
// for ever, so release() has the kernel forget the entries with that address:
// OpenWrt's kernel takes an address written to /proc/net/nf_conntrack for that
// (its patch "netfilter: add support for flushing conntrack via /proc"). The
// next packet of the flow is a new one, and is masqueraded. Other flows with
// that address lose their entry too and get another; none else is touched. Only
// a flow that began here is kept so: the answers of one that the far end began
// would be refused again, and its address forgotten again and again.
//
// Which tunnels, for each family: those whose firewall zone masquerades
// everything (`masq`, `masq6`), read as firewall4 reads it. Where it does not,
// by the zone's own masq_src or masq_dest or by a `nat` section or a SNAT
// redirect that names the zone, a packet with another source is meant to leave,
// and nothing is refused; nor where an option says something this module does
// not know. Nor are the answers of a flow the far end began, where the
// configuration is the user's own (a provider without a sign-in, the .conf
// import): between two sites the far end may know the LAN's addresses.
//
// A process tunnel is not here. Its engine ends every flow itself and sends no
// source address on, and its networks have guards of their own (burrow.guards).
//
// The table is not fw4's, so a reload of the firewall leaves it alone, and it
// needs no interface, so it is loaded before one is up: at boot before netifd
// starts (/etc/init.d/burrow-tunnel), before every reload of netifd or of the
// firewall that burrow asks for (burrow.routing reload_network,
// reload_firewall) and every ifup of its own (burrow.apply bring_up), and again
// after each interface event and by the service's tick. It is best effort: a
// table that cannot be loaded keeps no tunnel down, and there is none then.
//
// It is made from what is committed, read under the lock, and from what is up:
//
//   * an interface that is up keeps the addresses it has beside the ones it is
//     to get, until it has them;
//   * one that is guarded and is in no zone any more, or not configured, stays
//     guarded until its device is gone.
//
// What is loaded is asked of the kernel each time, and remembered nowhere else.
// What does not answer, or not in a way that is understood, is not taken for an
// empty answer: there is no table then, as when it cannot be loaded.
//
// CommonJS return, like the other core modules.

'use strict';

import { writefile, readfile, unlink, lstat } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');

const TABLE = 'burrow_source';
const LOCK = _common.RUN_DIR + '/burrow_source.lock';
const BATCH = _common.PRIVATE_DIR + '/burrow_source.nft';
// What was said last of each kind (say): each tick is a process of its own.
const SAID = _common.PRIVATE_DIR + '/burrow_source.said_';
// Held by whoever has flows begin anew, one at a time; AGAIN asks the one that
// is at it to go on for another interface event.
const WORKER = _common.RUN_DIR + '/burrow_source_worker.lock';
const AGAIN = _common.PRIVATE_DIR + '/burrow_source.again';
const LOCK_WAIT_MS = 5000, STEP_MS = 100;
// How many addresses one look has the kernel forget at most: each is a walk
// through its whole connection table, measured at 7 ms with 30000 entries and
// at 40 ms with 140000. settle() looks once a second, until SETTLE_LOOKS of them
// in a row found nothing and no more than SETTLE_MOST times.
const LOOK_MOST = 16, SETTLE_LOOKS = 10, SETTLE_MOST = 120;
// How long the removal of the package waits for the devices to go.
const GONE_WAIT_S = 10;
// The most a call of nft or ip may take, and the most it may say: two full sets
// are less than 200 KiB.
const CALL_MOST_MS = 5000, CALL_MOST_BYTES = 1048576;
const IFNAME = /^[A-Za-z0-9._@+-]{1,15}$/;
// Of a device in the firewall's configuration: one name, and no pattern.
const PLAIN = /^[A-Za-z0-9._@-]+$/;

// What a command answered in JSON, or null.
function parsed(r) {
	try { return (r.code === 0) ? json(r.stdout) : null; } catch (e) { return null; }
}

// What a test may replace.
let io;
io = {
	nft: function(args) { return _common.run_bounded([ 'nft', ...args ], CALL_MOST_MS, CALL_MOST_BYTES); },
	// Has the kernel forget every conntrack entry with the address `addr`.
	forget: function(addr) {
		return writefile(getenv('BURROW_CONNTRACK') || '/proc/net/nf_conntrack', addr + '\n') != null;
	},
	open: function(uci, name) {
		let pr = require('burrow.instance').provider(_common.account_provider(uci, uci.get('burrow', name, 'account')));
		return !pr.ok || pr.provider.capabilities.login == 'none';
	},
	// Whether the kernel has the device `dev`.
	present: function(dev) {
		return lstat((getenv('BURROW_SYS_ROOT') || (getenv('BURROW_TEST_ROOT') || '') + '/sys') + '/class/net/' + dev) != null;
	},
	// The addresses it has. Raised when they cannot be read.
	addresses: function(dev) {
		let r = _common.run_bounded([ 'ip', '-j', 'addr', 'show', 'dev', dev ], CALL_MOST_MS, CALL_MOST_BYTES);
		let l = parsed(r), out = [], seen = false;
		for (let d in ((type(l) == 'array') ? l : [])) {
			if (type(d) != 'object' || type(d.addr_info) != 'array')
				continue;
			seen = true;
			for (let a in d.addr_info)
				push(out, a.local);
		}
		// It may have gone since.
		if (!io.present(dev))
			return [];
		if (!seen || length(filter(out, (a) => _common.ip_words(a) == null)))
			die('the addresses of ' + dev + ' cannot be read');
		return out;
	},
	sleep: function(ms) { sleep(ms); }
};

function list_of(v) {
	return (v == null) ? [] : (type(v) == 'array') ? v : split(trim('' + v), /[ \t]+/);
}

// ── What firewall4 reads (its fw4.uc parse_bool, parse_family, parse_enum) ──
//
// Each answers null for a value firewall4 does not take.

function flag(v, unset) {
	return (v == null) ? unset : (type(v) != 'string') ? null : (index([ '1', 'on', 'true', 'yes' ], v) >= 0) ? true :
		(index([ '0', 'off', 'false', 'no' ], v) >= 0) ? false : null;
}

// The families of a section: `family` when it is set, else what its addresses
// `list` are of, else `unset`.
function families(v, list, unset) {
	if (type(v) == 'array')
		return null;
	if (v == null) {
		let four = false, six = false;
		for (let a in list) {
			if (index(a, ':') >= 0)
				six = true;
			else if (match(a, /^!?[ \t]*[0-9.\/-]+$/))
				four = true;
			else // The name of a network.
				four = six = true;
		}
		return (four || six) ? { four: four, six: six } : unset;
	}
	if (index([ 'any', 'all', '*' ], v) >= 0)
		return { four: true, six: true };
	if (v == 'inet' || index(v, '4') >= 0)
		return { four: true, six: false };
	return (index(v, '6') >= 0) ? { four: false, six: true } : null;
}

const TARGETS = [ 'accept', 'reject', 'drop', 'notrack', 'helper', 'mark', 'dscp', 'dnat', 'snat', 'masquerade' ];
function target_of(v, unset) {
	return (v == null) ? unset : (type(v) != 'string' || v == '') ? null :
		filter(TARGETS, (t) => substr(t, 0, length(v)) == lc(v))[0];
}

const BOTH = { four: true, six: true };
const add = (a, b) => ({ four: a.four || b.four, six: a.six || b.six });

// The families in which a packet may be meant to leave the device `dev` in zone
// section `zone` without the masquerading: a section of the user's says so, or
// may. A `nat` section that names no family and no addresses is of that of the
// zone, when it has one, and else IPv4's.
function excepted(uci, zone, dev) {
	let out = { four: false, six: false };
	let covers = (sec, z) => flag(sec.enabled, true) !== false && (z == zone.name || z == '*' || z == null) &&
		(sec.device == null || sec.device == dev || !match(sec.device, PLAIN));
	uci.foreach('firewall', 'nat', function(sec) {
		if (covers(sec, sec.src) && target_of(sec.target, 'masquerade') != 'masquerade')
			out = add(out, families(sec.family, [ ...list_of(sec.src_ip), ...list_of(sec.dest_ip), ...list_of(sec.snat_ip) ],
				{ four: true, six: zone.family != null }) || BOTH);
	});
	uci.foreach('firewall', 'redirect', function(sec) {
		if (target_of(sec.target, 'dnat') != 'dnat' && covers({ ...sec, device: null }, sec.dest))
			out = add(out, families(sec.family, [ ...list_of(sec.src_ip), ...list_of(sec.dest_ip), ...list_of(sec.src_dip) ], BOTH) || BOTH);
	});
	return out;
}

// Whether zone section `z` has the device and interface `dev`: true, false, or
// null when it may.
function zone_has(z, dev) {
	let hit = false;
	if (length(list_of(z.subnet)))
		hit = null;
	for (let n in [ ...list_of(z.network), ...list_of(z.device) ]) {
		let some = (substr(n, -1) == '+') ? substr(n, 0, -1) : n;
		if (!match(some, PLAIN))
			hit = null;
		else if (n == dev || (some != n && index(dev, some) == 0))
			return (hit === null) ? null : true;
	}
	return hit;
}

// The families zone section `z` masquerades altogether.
function masquerades(uci, z, dev) {
	let none = { four: false, six: false };
	let fam = families(z.family, [], BOTH), m4 = flag(z.masq, false), m6 = flag(z.masq6, false);
	if (fam == null || m4 == null || m6 == null)
		return none;
	let part = families(null, [ ...list_of(z.masq_src), ...list_of(z.masq_dest) ], none), ex = excepted(uci, z, dev);
	return { four: m4 && fam.four && !part.four && !ex.four, six: m6 && fam.six && !part.six && !ex.six };
}

// What the configuration says: { tunnels, free }. `tunnels` are the ones to
// guard, [ { dev, open, own4, own6 } ], `own4` and `own6` the interface's
// addresses, or null for a family that is not guarded. `free` are the names that
// are not to be, whatever is loaded for them; of a name in neither nothing is
// said.
function model(uci) {
	let out = [], free = {}, zones = [], names = {};
	uci.foreach('firewall', 'zone', function(sec) {
		// One it does not take is no zone to it.
		if (flag(sec.enabled, true) === true && type(sec.name) == 'string')
			push(zones, { ...sec });
	});
	for (let n in _common.list_instances(uci))
		names[_common.load_settings(uci, n).interface] = n;
	uci.foreach('network', 'interface', function(sec) {
		let dev = sec['.name'];
		if (!match(dev, IFNAME))
			return;
		if (sec.vpn_type != 'burrow' || sec.proto != 'wireguard') {
			free[dev] = true;
			return;
		}
		let its = filter(zones, (z) => zone_has(z, dev) !== false);
		if (!length(its))
			return;
		let on = { ...BOTH };
		for (let z in its) {
			let m = (zone_has(z, dev) === true) ? masquerades(uci, z, dev) : { four: false, six: false };
			on = { four: on.four && m.four, six: on.six && m.six };
		}
		if (!on.four && !on.six) {
			free[dev] = true;
			return;
		}
		let own = { '4': [], '6': [] };
		for (let a in list_of(sec.addresses)) {
			let w = _common.ip_words(split(a, '/')[0]);
			if (w)
				push(own[w.v6 ? '6' : '4'], split(a, '/')[0]);
		}
		push(out, { dev: dev, open: names[dev] == null || io.open(uci, names[dev]), own4: on.four ? own['4'] : null,
			own6: on.six ? own['6'] : null });
	});
	return { tunnels: sort(out, (a, b) => (a.dev < b.dev) ? -1 : 1), free: free };
}

// What `nft -j list ...` says, or null.
function listed(...what) {
	let v = parsed(io.nft([ '-j', 'list', ...what ]));
	return (type(v) == 'object' && type(v.nftables) == 'array') ? v.nftables : null;
}

// The table in the kernel: { version, tunnels, left }, `tunnels` as in model()
// and `left` the far addresses of refused flows by set; null when there is none.
// Raised when it cannot be read.
function loaded() {
	let l = listed('table', 'inet', TABLE);
	if (l == null) {
		let all = listed('tables', 'inet');
		if (all == null || length(filter(all, (o) => o.table && o.table.name == TABLE)))
			die('the table cannot be read');
		return null;
	}
	let sets = {}, version = null, by = {};
	for (let o in l) {
		if (o.set)
			sets[o.set.name] = map(o.set.elem || [], (e) => (type(e) == 'object' && e.elem) ? e.elem.val : e);
		if (o.counter && index(o.counter.name, 'v_') == 0)
			version = o.counter.name;
	}
	for (let f in [ '4', '6' ]) {
		for (let dev in (sets['tun' + f] || [])) {
			by[dev] ??= { dev: dev, open: index(sets.open || [], dev) >= 0, own4: null, own6: null };
			by[dev]['own' + f] = map(filter(sets['own' + f] || [], (e) => type(e) == 'object' && e.concat && e.concat[0] == dev),
				(e) => e.concat[1]);
		}
	}
	let left = {};
	for (let s in [ 'left4', 'left6' ])
		left[s] = filter(sets[s] || [], (a) => type(a) == 'string' && _common.ip_words(a));
	return { version: version, tunnels: values(by), left: left };
}

// What the kernel is to hold: the configuration, and what is up (see above).
// `had` is what it holds.
function wanted(uci, had) {
	let m = model(uci), out = [], names = map(m.tunnels, (t) => t.dev);
	for (let t in ((had && had.tunnels) || []))
		if (index(names, t.dev) < 0 && !m.free[t.dev] && io.present(t.dev))
			push(m.tunnels, t);
	for (let t in m.tunnels) {
		let more = io.present(t.dev) ? io.addresses(t.dev) : [], own = { ...t };
		for (let f in [ 'own4', 'own6' ]) {
			if (t[f] == null)
				continue;
			let seen = {};
			for (let a in [ ...t[f], ...more ]) {
				let w = _common.ip_words(a);
				if (w && !!w.v6 == (f == 'own6'))
					seen[join(' ', w.words)] ??= a;
			}
			own[f] = sort(values(seen));
		}
		push(out, own);
	}
	return sort(out, (a, b) => (a.dev < b.dev) ? -1 : 1);
}

function set_of(name, kind, elements, more) {
	return sprintf('\tset %s {\n\t\ttype %s\n%s%s\t}\n', name, kind, more || '',
		length(elements) ? '\t\telements = { ' + join(', ', elements) + ' }\n' : '');
}

function chain_of(name, lines) {
	return sprintf('\tchain %s {\n\t\t%s\n\t}\n', name, join('\n\t\t', lines));
}

const CONFIRMED = 'ct status & confirmed == confirmed';
// An answer to what the far end began, its destination as it was sent.
const ANSWER = 'oifname @open ct direction reply ct status & dnat != dnat accept';

function chains_of(n, ip) {
	return chain_of('forward' + n, [
		ANSWER,
		sprintf('ct direction original oifname . ct reply %s daddr @own%s accept', ip, n),
		sprintf('ct direction reply oifname . ct original %s daddr @own%s accept', ip, n),
		sprintf('ct direction original update @left%s { %s daddr }', n, ip),
		'counter name refused drop'
	]) + chain_of('leaving' + n, [
		sprintf('oifname . %s saddr @own%s accept', ip, n),
		ANSWER,
		sprintf('ct direction original %s update @left%s { %s daddr }', CONFIRMED, n, ip),
		'counter name refused drop'
	]);
}

// Takes the table out, whether it is there or not.
const NONE = sprintf('table inet %s {\n}\ndelete table inet %s\n', TABLE, TABLE);

// The table for `tunnels` (wanted) as one nft batch: NONE for none.
function render(tunnels) {
	if (!length(tunnels))
		return NONE;
	let q = (s) => '"' + s + '"';
	let body = '\tcounter refused {\n\t}\n' +
		set_of('open', 'ifname', map(filter(tunnels, (t) => t.open), (t) => q(t.dev)));
	for (let f in [ [ '4', 'ipv4_addr' ], [ '6', 'ipv6_addr' ] ]) {
		let on = filter(tunnels, (t) => t['own' + f[0]] != null), own = [];
		for (let t in on)
			for (let a in t['own' + f[0]])
				push(own, q(t.dev) + ' . ' + a);
		body += set_of('tun' + f[0], 'ifname', map(on, (t) => q(t.dev))) +
			set_of('own' + f[0], 'ifname . ' + f[1], own) +
			set_of('left' + f[0], f[1], [], '\t\tsize 1024\n\t\tflags dynamic,timeout\n\t\ttimeout 2m\n');
	}
	body += chain_of('forward', [
		'type filter hook forward priority filter - 5; policy accept;',
		'oifname @tun4 meta nfproto ipv4 ' + CONFIRMED + ' jump forward4',
		'oifname @tun6 meta nfproto ipv6 ' + CONFIRMED + ' jump forward6'
	]) + chain_of('leaving', [
		'type filter hook postrouting priority srcnat + 10; policy accept;',
		'oifname @tun4 meta nfproto ipv4 jump leaving4',
		'oifname @tun6 meta nfproto ipv6 jump leaving6'
	]) + chains_of('4', 'ip') + chains_of('6', 'ip6');
	return NONE + sprintf('table inet %s {\n\tcounter v_%s {\n\t}\n%s}\n', TABLE, require('burrow.guards').fnv(body), body);
}

// The name of the counter that says which rendering a table is.
function version_of(text) {
	return match(text, /counter (v_[0-9a-f]{8})/)[1];
}

// `why` in the log, once for as long as it lasts; null when it is over.
function say(what, why) {
	let was = readfile(SAID + what);
	if (why == null) {
		if (was != null)
			unlink(SAID + what);
	} else if (why != was) {
		_common.log(why);
		_common.atomic_write(SAID + what, why, 0o600);
	}
}

// Whether the kernel took the batch `text`.
function put(text) {
	let ok = false;
	try { ok = _common.atomic_write(BATCH, text, 0o600) && io.nft([ '-f', BATCH ]).code === 0; } catch (e) { }
	unlink(BATCH);
	return ok;
}

// Have the kernel hold the table that is wanted, and none when nothing is: true
// or 'none' when it does. When what is wanted cannot be told or does not load
// that is said, and tried again by the tick; there is no table then, since the
// one before may refuse an address a tunnel has by now. A tunnel works without
// it as it did before there was one.
function sync() {
	let lock = null;
	for (let i = 0; i < LOCK_WAIT_MS / STEP_MS && !_common.expired() && !(lock = _common.acquire_owned_lock(LOCK)); i++) {
		if (_common.lock_refused() != null)
			break;
		io.sleep(STEP_MS);
	}
	if (!lock)
		return false;
	let ok = false, why = 'they do not load';
	try {
		let had = loaded();
		// Read now, not by the caller before it had the lock.
		let text = render(wanted(cursor(), had));
		if (text == NONE)
			ok = put(NONE) && 'none';
		else
			ok = (had != null && had.version == version_of(text)) || put(text);
		// Over only once it was there and could be read.
		if (ok && (had != null || ok == 'none'))
			say('load', null);
	} catch (e) {
		why = e.message;
	}
	if (!ok)
		say('load', sprintf('the rules that keep other source addresses out of the tunnels are %s: %s; tried again',
			put(NONE) ? 'not there now' : 'those of before', why));
	_common.release_owned_lock(lock);
	return ok;
}

// One look: the far addresses of flows that were refused are taken out of the
// sets, no more than LOOK_MOST, and forgotten by the kernel. One that cannot be
// taken out is not forgotten either, or it would be each time. The number of
// addresses, or null when the kernel does not take them: those that were taken
// out by then wait for the next packet of their flow, which is refused and puts
// them back.
function look() {
	let had = loaded(), n = 0;
	for (let set in [ 'left4', 'left6' ]) {
		let l = slice((had && had.left[set]) || [], 0, LOOK_MOST - n);
		if (!length(l))
			continue;
		let take = [ 'delete', 'element', 'inet', TABLE, set, '{ ' + join(', ', l) + ' }' ];
		if (io.nft(take).code != 0) {
			say('take', 'the flows refused in a tunnel cannot be taken out of the list; tried again');
			return null;
		}
		for (let a in l) {
			if (!io.forget(a)) {
				say('forget', 'flows from before a tunnel cannot be made to begin anew: the kernel does not take it');
				return null;
			}
			n++;
		}
		// What was refused once more before it was forgotten.
		had = loaded();
		l = filter((had && had.left[set]) || [], (a) => index(l, a) >= 0);
		if (length(l))
			io.nft([ 'delete', 'element', 'inet', TABLE, set, '{ ' + join(', ', l) + ' }' ]);
	}
	if (n > 0) {
		say('take', null);
		say('forget', null);
	}
	return n;
}

// look(), or null when the table cannot be read: that is sync()'s to say.
function try_look() {
	try { return look(); } catch (e) { return null; }
}

// The tick's look. Nothing while another process is at it.
function release() {
	let lock = _common.acquire_owned_lock(WORKER);
	if (!lock)
		return 0;
	let n = try_look();
	_common.release_owned_lock(lock);
	return n;
}

// The table, and then the flows of the first seconds of an interface. While one
// process does that, another asks it to begin again and is done.
function settle() {
	sync();
	let lock = _common.acquire_owned_lock(WORKER);
	if (!lock) {
		_common.atomic_write(AGAIN, '', 0o600);
		return;
	}
	for (let more = true; more; more = lstat(AGAIN) != null) {
		unlink(AGAIN);
		for (let i = 0, quiet = 0; i < SETTLE_MOST && quiet < SETTLE_LOOKS; i++) {
			let n = try_look();
			if (n == null)
				break;
			quiet = n ? 0 : quiet + 1;
			io.sleep(1000);
		}
	}
	_common.release_owned_lock(lock);
}

// For the removal of the package: wait for the devices to go, and the table with
// them. Whether it is gone.
function gone() {
	return _common.with_deadline(_common.clock.now() + GONE_WAIT_S, function() {
		while (sync() != 'none') {
			if (_common.time_left() <= 1)
				return false;
			io.sleep(1000);
		}
		return true;
	});
}

return { io, model, loaded, render, sync, release, settle, gone, TABLE, LOOK_MOST, SETTLE_MOST };
