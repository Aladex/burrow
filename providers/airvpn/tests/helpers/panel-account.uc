// SPDX-License-Identifier: MIT
// The scripted account behind the production context, for the panel tests
// and for their second processes. The curl stub answers from files, so the
// device list is written to its file before each request, and a device
// action the request carries is given to the scripted service first, as on
// the real one — so an answer which is lost leaves the action done (the
// stub is then made to exit with curl's 52, an empty reply: no status line
// reached the client). Every
// request still goes through the production context's http() and the stub;
// the requests of every service, not the device one alone, can be held or
// made to end the process before the service sees them.
//
// install() also gives the contexts of the process what a test needs: a
// clock the test moves ahead (the real one plus an offset, which save()
// keeps for the second processes, so a cooldown the account stored can be
// over without a sleep), a store which refuses writes, fixed randomness, a
// pause at a request which matches a text (a marker file is written, and
// the request waits for the go file) once the service performed it, so its
// answer is held, or with pause.before before the service sees it, and a
// process which dies either before such a request, so that the service
// never sees it, or right after the service performed it, so that it never
// sees the answer.
//
// The service's state is one per process, so a second process is given it
// in a file (opts.state): it reads the file first and writes it back after
// every device action it has the service perform, and the test reads the
// file again once the process is done.

'use strict';

import { readfile, writefile, unlink, stat } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/../fixtures/airvpn_world.uc')();
const CTX = require('burrow.ctx');

const SERVICE = W.BASE + '/devices/';

function clone(v) {
	return json(sprintf('%J', v));
}

// opts: { responses: dir of the curl stub, state: file, now: fn,
//         dry: true | 'account', random: fn, pause: { match, marker, go },
//         die_on: text, die_after: text }
function make(opts) {
	opts = opts || {};
	let offset = 0;
	let now = (type(opts.now) == 'function') ? opts.now : function() { return time() + offset; };
	let world = W.make({ now: now });
	let journal = [];
	// Other accounts of the service, each with devices of its own, by the
	// API key their requests carry; a request with any other key is the
	// first account's.
	let others = {};
	let world_of = function(req) {
		for (let k, v in (req.headers || {}))
			if (lc(k) == 'api-key' && others[v] != null)
				return others[v];
		return world;
	};

	// The service's state as a process leaves it for the next one.
	let state_doc = function() {
		return { devices: world.devices, made: world.made, actions: world.actions, offset: offset };
	};
	let save = function(path) {
		writefile(path, sprintf('%J', state_doc()));
	};
	// The end of a process which is made to die: a raised error would only
	// be caught and answered, as a failing call is.
	let crash = function() {
		warn('simulated crash\n');
		exit(70);
	};

	// The response the curl stub will answer for the devices service.
	let answer_file = function(res) {
		if (res == null) {
			// A lost answer, as curl reports one: the connection closed after
			// the request went out, no status line arrived. The header dump
			// is empty, which is how the context tells.
			writefile(opts.responses + '/devices.headers', '');
			writefile(opts.responses + '/devices', '000\n\n');
			writefile(opts.responses + '/devices.exit', '52');
			return;
		}
		let status = (type(res.status) == 'int') ? res.status : 200;
		let body = sprintf('%J', res.body);
		let headers = 'HTTP/1.1 ' + status + ' X\r\n';
		if (type(res.headers) == 'object')
			for (let k, v in res.headers)
				headers += '' + k + ': ' + v + '\r\n';
		writefile(opts.responses + '/devices.headers', headers + '\r\n');
		writefile(opts.responses + '/devices', status + '\n' + body + '\n');
		unlink(opts.responses + '/devices.exit');
	};

	// The request held where it is: the marker written, until the go file.
	let hold = function() {
		writefile(opts.pause.marker, 'paused');
		for (let t = 0; t < 600 && !stat(opts.pause.go); t++)
			sleep(50);
	};

	let wrapped = function(real) {
		return function(req) {
			if (type(req) != 'object' || type(req.url) != 'string')
				return real(req);
			// A request of any service can end the process here, before the
			// service sees it; be given to the service and then end the
			// process before it sees the answer; or be held until the test
			// lets it go, before the service sees it or once it has.
			let text = req.method + ' ' + req.url + ' ' + ((req.form != null) ? sprintf('%J', req.form) : '');
			if (opts.die_on != null && index(text, opts.die_on) >= 0)
				crash();
			let held = opts.pause != null && index(text, opts.pause.match) >= 0;
			if (held && opts.pause.before)
				hold();
			if (index(req.url, SERVICE) == 0) {
				push(journal, { method: req.method, url: req.url,
					form: (req.form != null) ? sprintf('%J', req.form) : null });
				answer_file(world_of(req).respond(clone(req)));
				if (opts.state != null)
					save(opts.state);
			}
			if (opts.die_after != null && index(text, opts.die_after) >= 0)
				crash();
			if (held && !opts.pause.before)
				hold();
			return real(req);
		};
	};

	return {
		world: world,
		journal: journal,
		now: now,
		// Moves the clock of this process ahead; the next save() hands the
		// new time to the second processes.
		advance: function(seconds) { offset += seconds; },
		// Every context of this process is made with the test's hooks.
		install: function() {
			let real_make = CTX.make;
			CTX.make = function(o) {
				o.now = now;
				let ctx = real_make(o);
				ctx.http = wrapped(ctx.http);
				let scope = (opts.dry === 'account') ? 'secrets' : (opts.dry === true) ? 'instance_secrets' : null;
				if (scope != null && ctx[scope] != null) {
					let st = ctx[scope];
					ctx[scope] = { get: function(k) { return st.get(k); }, set: function() { return false; },
						delete: function() { return false; } };
				}
				if (opts.random != null)
					ctx.random = opts.random;
				return ctx;
			};
			return real_make;
		},
		// The scripted service of another account, signed in with `key`:
		// made on the first call, with no devices. Its state stays in this
		// process; save() hands on the first account's only.
		account: function(key) {
			if (others[key] == null) {
				let w = W.make({ now: now });
				w.key = key;
				w.devices = [];
				others[key] = w;
			}
			return others[key];
		},
		save: save,
		load: function(path) {
			let doc = json(readfile(path) || '{}');
			if (type(doc.devices) == 'array')
				world.devices = doc.devices;
			if (type(doc.made) == 'int')
				world.made = doc.made;
			if (type(doc.actions) == 'array')
				world.actions = doc.actions;
			if (type(doc.offset) == 'int')
				offset = doc.offset;
		},
		// The device actions the service received, in order.
		actions: function() {
			return map(world.actions, function(a) { return a.action; });
		}
	};
}

return { make, SERVICE };
