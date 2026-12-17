#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Proton VPN provider driven by the core as it runs on a router: the
// production context, the rpcd sign-in and apply, the core's renewal and
// clear, with the scripted API of fixtures/proton_world.uc behind the curl
// stub (each request's answer is written where the stub reads it, so the
// request still goes through ctx.http() and curl). A regression of the core
// that leaves Proton without a tunnel shows here, not only in the
// provider's own contract tests. Run via tests/run.sh, in a child process
// whose `ip` and `nft` are models (helpers/kernel.uc): the host's are never
// run.

'use strict';

import { readfile, writefile, unlink, mkdir } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const KERNEL = loadfile(HERE + '/../../../burrow/tests/helpers/kernel.uc')();
KERNEL.modelled(sourcepath());
const W = loadfile(HERE + '/fixtures/proton_world.uc')();
const LOGICALS = json(readfile(W.LOGICALS_FILE));
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const RT = require('burrow.routing');
const CTX = require('burrow.ctx');
const KEYS = require('burrow.provider.proton.keys');
const RPC = loadfile(global.RPCD)().burrow;

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}

// ── the scripted API behind the curl stub ────────────────────────────────
let world = W.make({ now: time });
function answer(res) {
	if (res == null) {
		unlink(RESPONSES + '/https');
		return;
	}
	let status = (type(res.status) == 'int') ? res.status : 200;
	let headers = 'HTTP/1.1 ' + status + ' X\r\n';
	for (let k, v in (type(res.headers) == 'object' ? res.headers : {}))
		headers += '' + k + ': ' + v + '\r\n';
	writefile(RESPONSES + '/https.headers', headers + '\r\n');
	writefile(RESPONSES + '/https', status + '\n' +
		((type(res.body) == 'string') ? res.body : sprintf('%J', res.body)) + '\n');
}
let real_make = CTX.make;
CTX.make = function(o) {
	let c = real_make(o);
	let h = c.http;
	c.http = function(req) {
		if (type(req) == 'object' && type(req.url) == 'string')
			answer(world.respond(json(sprintf('%J', req))));
		return h(req);
	};
	return c;
};
// The requests the API received since `n`, as "METHOD path".
function asked(n) {
	let out = [];
	for (let i = n; i < length(world.log); i++)
		push(out, world.log[i].method + ' ' + split(replace(world.log[i].url, W.BASE, ''), '?')[0]);
	return out;
}
// The certificates the API holds that are not superseded.
function live_certs() {
	let out = [];
	for (let s, c in world.certs)
		if (!c.superseded)
			push(out, c);
	return out;
}

// ── the router ───────────────────────────────────────────────────────────
system([ 'rm', '-rf', RESPONSES ]);
mkdir(RESPONSES);
unlink(R.STORE);
unlink(STATE + '/accounts/proton1.json');
writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
let real_dump = RT.netifd_dump;
RT.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth0', metric: 0,
		route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
let real_refusal = RT.stack_refusal;
RT.stack_refusal = function(dev) { return null; };
global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN },
	proton1: { '.type': 'account', '.name': 'proton1', provider: 'proton', label: 'proton', n: '1' } },
	network: {}, firewall: {}, dhcp: {} };

function peer_of(c, iface) {
	let p = null;
	c.foreach('network', 'wireguard_' + iface, function(sec) { p = sec; });
	return p;
}
function logical(name) {
	for (let l in LOGICALS.LogicalServers)
		if (l.Name == name)
			return l;
	return null;
}
// The WireGuard key Proton expects of the instance: the one its stored seed
// gives.
function expected_key(name) {
	let res = I.resolve(cursor(), name);
	let ctx = I.context(res.provider, { uci: cursor(), instance: name, settings: res.s });
	let seed = ctx.instance_secrets.get('key_seed');
	return { seed: seed, wg: KEYS.wg_private(ctx, seed).wg_private, pem: KEYS.pem_from_seed(ctx, seed).pem_public };
}

// ── sign-in and server list through the page's calls ─────────────────────
let r1 = RPC.login.call({ args: { account: 'proton1', payload: { step: 'info', username: W.USER } } });
let srp = (type(r1) == 'object' && type(r1.next) == 'object' && type(r1.next.data) == 'object') ?
	r1.next.data.srp_session : null;
let r2 = RPC.login.call({ args: { account: 'proton1', payload: { step: 'proof', username: W.USER,
	srp_session: srp, client_ephemeral: W.EPHEMERAL, client_proof: W.GOOD_PROOF } } });
ok('signing in through rpcd and the production context works', type(r2) == 'object' && r2.ok === true,
	sprintf('%J', [ r1, r2 ]));
let rf = CACHE.refresh(cursor(), 'proton');
ok('the core refreshes the server list', rf.ok === true, sprintf('%J', rf));

// ── a full apply ─────────────────────────────────────────────────────────
let made = A.create_instance(cursor(), 'main', 'proton1');
let iface = made.interface;
{
	let c = cursor();
	for (let k, v in { locations: [ 'nl' ], auto_routing: '1', vpn_dns: 'standard' })
		c.set('burrow', 'main', k, v);
	c.commit('burrow');
}
let n = length(world.log);
let ap = RPC.apply.call({ args: { instance: 'main' } });
ok('an apply through rpcd connects', type(ap) == 'object' && ap.state == 'success' && ap.interface == iface,
	sprintf('%J', [ made, ap ]));
let c = cursor();
let peer = peer_of(c, iface);
let rec = R.read('main');
let key = expected_key('main');
let certs = live_certs();
eq('one certificate is asked for, with the key the instance keeps', [ length(filter(asked(n),
	(a) => a == 'POST /vpn/v1/certificate')), length(certs), length(certs) ? certs[0].key : null ], [ 1, 1, key.pem ]);
ok('the interface is a WireGuard one with the private key of that key', c.get('network', iface, 'proto') == 'wireguard' &&
	key.wg != null && c.get('network', iface, 'private_key') == key.wg, sprintf('%J', c.get_all('network', iface)));
eq('and Proton\'s addresses and resolvers', [ c.get('network', iface, 'addresses'), c.get('network', iface, 'dns') ],
	[ [ '10.2.0.2/32', 'fd54:20a4:d33b:b10c:0:2:0:2/128' ], [ '10.2.0.1', 'fd54:20a4:d33b:b10c:0:2:0:1' ] ]);
let lg = (peer != null) ? logical(peer.burrow_gateway) : null;
ok('the peer is a Dutch server of the list, its key and its address', lg != null && lg.ExitCountry == 'NL' &&
	peer.public_key == lg.Servers[0].X25519PublicKey && peer.endpoint_host == lg.Servers[0].EntryIP &&
	peer.endpoint_port == '51820', sprintf('%J', peer));
ok('the registration is recorded for the instance, its account and the certificate',
	type(rec) == 'object' && rec.provider == 'proton' && rec.account == 'proton1' && type(rec.registration) == 'object' &&
	length(certs) && rec.registration.id == certs[0].serial && rec.registration.expires_at == certs[0].expires,
	sprintf('%J', rec));
ok('and it is settled: nothing pending, the interface tagged with it', rec.pending == null &&
	match(c.get('network', iface, 'burrow_registration') || '', /^[0-9a-f]{16}$/) != null,
	sprintf('%J', [ rec, c.get_all('network', iface) ]));

// ── a cached apply ───────────────────────────────────────────────────────
n = length(world.log);
let serial = rec.registration.id;
ap = RPC.apply.call({ args: { instance: 'main' } });
ok('applying again connects from the registration it has', type(ap) == 'object' && ap.state == 'success',
	sprintf('%J', ap));
eq('without asking for a certificate', filter(asked(n), (a) => index(a, 'certificate') >= 0), []);
ok('the key and the registration are the same', cursor().get('network', iface, 'private_key') == key.wg &&
	R.read('main').registration.id == serial && expected_key('main').seed == key.seed, sprintf('%J', R.read('main')));

// ── the core's renewal ───────────────────────────────────────────────────
n = length(world.log);
let rn = A.renew_registration(cursor(), 'main');
certs = live_certs();
ok('a renewal goes through', type(rn) == 'object' && rn.ok === true && rn.key_changed === false, sprintf('%J', rn));
eq('it renews the certificate of the same key, once, and drops the old one', [ asked(n), length(certs),
	length(certs) ? certs[0].key : null ], [ [ 'POST /vpn/v1/certificate', 'DELETE /vpn/v1/certificate' ], 1, key.pem ]);
ok('the record follows the new certificate, the interface keeps its key', R.read('main').registration.id != serial &&
	length(certs) && R.read('main').registration.id == certs[0].serial &&
	cursor().get('network', iface, 'private_key') == key.wg, sprintf('%J', R.read('main')));

// ── clear ────────────────────────────────────────────────────────────────
let cl = RPC.clear_credentials.call({ args: { instance: 'main' } });
ok('clearing the credentials goes through and says the certificate is retained', type(cl) == 'object' && cl.ok === true &&
	index(cl.retained || '', 'Proton certificates cannot be revoked') == 0, sprintf('%J', cl));
ok('the record and the key are gone', R.read('main') == null && cursor().get('network', iface, 'private_key') == null &&
	expected_key('main').seed == null, sprintf('%J', [ R.read('main'), cursor().get_all('network', iface) ]));
ap = RPC.apply.call({ args: { instance: 'main' } });
ok('the next apply registers a new key', type(ap) == 'object' && ap.state == 'success' && expected_key('main').seed != null &&
	expected_key('main').seed != key.seed && R.read('main') != null, sprintf('%J', ap));

// ── delete ───────────────────────────────────────────────────────────────
let del = RPC.delete_instance.call({ args: { instance: 'main' } });
ok('deleting the instance removes it, its interface and its record', type(del) == 'object' && del.ok === true &&
	cursor().get('burrow', 'main') == null && cursor().get('network', iface) == null && R.read('main') == null,
	sprintf('%J', del));

ok('ip and nft are the models, and nothing was asked of them but the default route they answer',
	KERNEL.active() && !length(KERNEL.unanswered()), KERNEL.calls());

// ── cleanup ──────────────────────────────────────────────────────────────
CTX.make = real_make;
RT.netifd_dump = real_dump;
RT.stack_refusal = real_refusal;
system([ 'rm', '-rf', RESPONSES ]);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(R.STORE);
unlink(STATE + '/accounts/proton1.json');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON CORE TESTS PASSED');
exit(fails ? 1 : 0);
